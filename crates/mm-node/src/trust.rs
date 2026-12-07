//! The node's trust store: the mesh trust set of `mm-admission`, kept on
//! disk and acted on (design §6.7, §6.8, §9.1, §9.2, §9.4; v1.4 rows 23,
//! 27, 28 and 33).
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
//! - **Keep** (§9.1): the pruner deletes a trust statement exactly when
//!   [`TrustSet::kept_links`] leaves it out, asking once per pass.
//! - **Fetch** (row 23, row 27 (c)): after each trust sync, after storing a
//!   revocation, and again after each link it stores (a walk names only
//!   its first missing link), the node asks its Ready peers for
//!   [`TrustSet::missing_links`] with GetObjects (op 4, unsalted).
//! - **Alert**: a link no Ready peer holds is alerted on with
//!   [`TrustSet::missing_link_details`], and so is everything
//!   [`TrustSet::chain_alerts`] lists (row 33 (d)): see [`TrustAlerts`].
//! - **Kit export** (§6.7): kit keys 7 and 9 from
//!   [`JoinKit::fill_revocations`]; key 9 also names what this node still
//!   holds back. An export whose required groups pass key 7's bound fails
//!   with [`mm_admission::Error::KitTooLarge`].

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use mm_admission::ids::{Kid, NodeId, Oid};
use mm_admission::kit::JoinKit;
use mm_admission::net::Clock;
use mm_admission::object::{Body, MAX_OBJECT_BYTES, ObjectType, SignedObject};
use mm_admission::trust::{ChainAlert, ClockState, Inserted, MissingLink, Source, TrustSet};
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

/// Most objects one PutObjects carries.
pub const MAX_PUT_OBJECTS: usize = 64;

/// Most waiting objects kept that are not revocations or suspension votes
/// (as [`mm_admission::trust::MAX_PENDING`]); revocations that wait are
/// never dropped (§6.6).
const MAX_PENDING_ROWS: i64 = mm_admission::trust::MAX_PENDING as i64;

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
CREATE TABLE IF NOT EXISTS bookmarks (
    peer BLOB PRIMARY KEY,
    epoch BLOB NOT NULL,
    seq INTEGER NOT NULL
);
";

/// Who sent a waiting object, as the `pending` table keeps it: NULL for
/// the node itself, an empty blob for a join kit, a peer's node id.
fn sender_to_sql(from: Source) -> Option<Vec<u8>> {
    match from {
        Source::Local => None,
        Source::Kit => Some(Vec::new()),
        Source::Peer(p) => Some(p.0.to_vec()),
    }
}

fn sender_from_sql(b: Option<Vec<u8>>) -> Source {
    match b {
        None => Source::Local,
        Some(b) if b.is_empty() => Source::Kit,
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
    /// leaves undecided.
    pub missing_links: Vec<MissingLink>,
    /// Held statements of a revoked key that no link the node asks for
    /// would settle (a dispute, a walk ending at a link signed by another
    /// key, a `last_good` not held where no fetch is due).
    pub chain_alerts: Vec<ChainAlert>,
    /// Subjects held back under kit key 9: from opening the store (the
    /// kit's names on first start, the stored hold after a restart) until
    /// a complete trust sync brings their Revocations; after each sync,
    /// those its peers did not hold Revocations for either.
    pub withheld: Vec<Kid>,
}

impl TrustAlerts {
    pub fn is_empty(&self) -> bool {
        self.missing_links.is_empty() && self.chain_alerts.is_empty() && self.withheld.is_empty()
    }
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
}

impl Db {
    fn new(conn: Connection, set: &TrustSet, refused: Vec<Vec<u8>>) -> Result<Self, TrustError> {
        let mut db = Self {
            conn,
            logged: HashSet::new(),
            peer_rows: HashMap::new(),
            refused,
            unannounced: Vec::new(),
        };
        db.reindex(set)?;
        Ok(db)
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
        let db = Db::new(conn, &set, refused)?;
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
        lock(&self.shared.alerts).clone()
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

    /// Verifies and stores `obj`, keeping it on disk. Returns the oids
    /// newly stored: the object and the waiting ones it unlocked (and any
    /// log row a reload refused that it makes acceptable). An object that
    /// waits for its signer is kept on disk as waiting, with its sender.
    ///
    /// A [`TrustError::Db`] means the trust set may hold what the disk does
    /// not: a stored object is written by the next sweep, but a waiting one
    /// is not, so the caller must not move a bookmark past it.
    pub fn insert_from(&self, obj: SignedObject, from: Source) -> Result<Vec<Oid>, TrustError> {
        let mut set = self.write();
        let r = set.insert_from(obj.clone(), from)?;
        let mut db = self.db();
        match r {
            Inserted::Stored { oid, also, .. } => {
                let mut stored = vec![oid];
                stored.extend(also);
                stored.extend(retry_refused(&mut db, &mut set));
                record(&mut db, &set, &stored)?;
                Ok(stored)
            }
            Inserted::Pending => {
                let removes = removes_trust(obj.object_type());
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
                    db.conn.execute(
                        "DELETE FROM pending WHERE removes_trust = 0 AND rowid NOT IN
                         (SELECT rowid FROM pending WHERE removes_trust = 0
                          ORDER BY rowid DESC LIMIT ?1)",
                        [MAX_PENDING_ROWS],
                    )?;
                }
                Ok(Vec::new())
            }
            Inserted::Duplicate | Inserted::Stale => Ok(Vec::new()),
        }
    }

    /// As [`Self::insert_from`], from wire bytes (size limit first).
    pub fn insert_bytes(&self, bytes: &[u8], from: Source) -> Result<Vec<Oid>, TrustError> {
        let obj = SignedObject::decode(bytes, MAX_OBJECT_BYTES)?;
        self.insert_from(obj, from)
    }

    /// Writes to disk every object the trust set holds that the log does
    /// not: those stored behind this store's back, as when the
    /// authenticator absorbs a joiner's bundle before it accepts (§6.7 step
    /// 5). Returns their oids, with those that a sweep inside another step
    /// (the hold's end, the pruner) wrote since the last call, so the node
    /// pushes and acts on each once.
    pub fn sweep(&self) -> Result<Vec<Oid>, TrustError> {
        let set = self.read();
        let mut db = self.db();
        let mut new = sweep_into(&mut db, &set)?;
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
        if remaining.len() == held.len() {
            return Ok(false);
        }
        db.conn.execute(
            "UPDATE meta SET v = ?1 WHERE k = 'hold'",
            [kids_to_bytes(&remaining)],
        )?;
        set.end_withheld();
        set.hold_withheld(&remaining);
        Ok(true)
    }

    // ----- the §9.1 pruner -----

    /// Deletes every trust statement [`TrustSet::kept_links`] does not keep
    /// at mesh time `tau_ms`, asking it once. NodeKeys and PeerRecords
    /// follow their own rows and are not touched here. Returns how many
    /// were deleted.
    pub fn prune(&self, tau_ms: u64) -> Result<usize, TrustError> {
        let mut set = self.write();
        let mut db = self.db();
        // Under the same lock: what the authenticator stored a moment ago
        // must be on disk before the set is rebuilt from the disk.
        let swept = sweep_into(&mut db, &set)?;
        db.unannounced.extend(swept);
        let kept: HashSet<Oid> = set.kept_links(tau_ms).into_iter().collect();
        let genesis = self.shared.genesis.oid();
        let drop: Vec<Oid> = set
            .objects()
            .into_iter()
            .filter(|o| o.object_type().is_trust_class())
            .map(SignedObject::oid)
            .filter(|o| *o != genesis && !kept.contains(o))
            .collect();
        if drop.is_empty() {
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
        *set = fresh;
        db.reindex(&set)?;
        Ok(drop.len())
    }

    // ----- chain links (rows 23, 27 (c), 33 (d)) -----

    /// Asks `peers` for the missing chain links at `tau_ms`, again after
    /// each round that stored one (a walk names only its first missing
    /// link), until none is missing or a round brings nothing new. Only
    /// objects asked for are stored. A link that no peer holds is kept as
    /// an alert, with its evidence. Returns the oids stored.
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
        // Each round stores at least one new object or stops, so this ends;
        // the bound is only a guard.
        for _ in 0..10_000 {
            let details = self.read().missing_link_details(tau_ms);
            let mut want: BTreeSet<Oid> = details.iter().map(|d| d.oid).collect();
            if want.is_empty() {
                lock(&self.shared.alerts).missing_links.clear();
                break;
            }
            let mut got = false;
            for (kid, p) in peers {
                if want.is_empty() {
                    break;
                }
                let ask: Vec<Oid> = want.iter().copied().take(MAX_GET_IDS).collect();
                let Some(objs) = get(p, ask).await else {
                    continue;
                };
                for b in objs {
                    let Ok(obj) = SignedObject::decode(&b, MAX_OBJECT_BYTES) else {
                        continue;
                    };
                    if !want.contains(&obj.oid()) {
                        continue;
                    }
                    if let Ok(new) = self.insert_from(obj, Source::Peer(*kid))
                        && !new.is_empty()
                    {
                        got = true;
                        stored.extend(new);
                    }
                }
                want.retain(|o| !self.contains(o));
            }
            if !got {
                let unheld: Vec<MissingLink> = details
                    .into_iter()
                    .filter(|d| want.contains(&d.oid))
                    .collect();
                let mut a = lock(&self.shared.alerts);
                if a.missing_links != unheld {
                    for m in &unheld {
                        tracing::warn!(
                            key = %m.key,
                            last_good = %m.last_good,
                            link = %m.oid,
                            undecided = m.undecided.len(),
                            "operator chain link held by no Ready peer"
                        );
                    }
                    a.missing_links = unheld;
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

/// Writes what `set` holds and the log does not, in the order the set
/// stored it (see [`NodeTrust::sweep`]). Returns the oids written.
fn sweep_into(db: &mut Db, set: &TrustSet) -> Result<Vec<Oid>, TrustError> {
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
    let mut unlocked = false;
    for (b, sender) in waiting {
        // What no longer verifies (it should all) is simply not held.
        unlocked |= set
            .insert_bytes(&b, sender_from_sql(sender))
            .is_ok_and(|r| r.is_stored());
    }
    if unlocked && !rest.is_empty() {
        rest = replay(set, rest).1;
    }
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
