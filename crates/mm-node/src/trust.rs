//! The node's trust store: the mesh trust set of `mm-admission`, kept on
//! disk and acted on (design §6.7, §6.8, §9.1, §9.2, §9.4; v1.4 rows 23,
//! 27, 28 and 33).
//!
//! [`NodeTrust`] holds the live [`TrustSet`] that the node's
//! [`mm_admission::net::AlliedAuthenticator`] judges every session against,
//! and keeps it in `trust.db` beside the node's store:
//!
//! - every stored object in a local log (`log_epoch`, `seq`, §9.2), which
//!   StateDelta (op 2) serves to peers and a restart reloads;
//! - objects waiting for their signer, so a revocation that waits is not
//!   lost by a restart;
//! - a bookmark per peer;
//! - kit key 9's hold (row 33 (c)). It is not a stored object, so it is
//!   kept on its own: a node restarted from its store still holds back the
//!   nodes its kit named, until a trust sync brings their Revocations.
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

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use mm_admission::ids::{Kid, Oid};
use mm_admission::kit::JoinKit;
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
    bytes BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS bookmarks (
    peer BLOB PRIMARY KEY,
    epoch BLOB NOT NULL,
    seq INTEGER NOT NULL
);
";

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
}

struct Db {
    conn: Connection,
    /// The oids in the log, so a sweep for objects stored behind the
    /// store's back (a mode-4 bundle the authenticator absorbed) is cheap.
    logged: HashSet<Oid>,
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
        let meta = |conn: &Connection, k: &str| -> rusqlite::Result<Option<Vec<u8>>> {
            conn.query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
                .optional()
        };
        let mesh = initial.mesh_id();
        let (set, epoch, genesis) =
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
                    for o in initial.objects() {
                        tx.execute(
                            "INSERT OR IGNORE INTO log (oid, t, bytes) VALUES (?1, ?2, ?3)",
                            params![o.oid().0.to_vec(), o.object_type().code(), o.encode()],
                        )?;
                    }
                    tx.commit()?;
                    (initial, epoch, genesis)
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
                    load_rows(&conn, &mut set)?;
                    set.end_withheld();
                    set.hold_withheld(&hold);
                    (set, epoch, genesis)
                }
            };
        let logged = {
            let mut q = conn.prepare("SELECT oid FROM log")?;
            q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .filter_map(|r| r.ok().and_then(|b| oid_from(&b)))
                .collect()
        };
        // The hold is alerted from the start, not only after a sync.
        let alerts = TrustAlerts {
            withheld: set.withheld(),
            ..TrustAlerts::default()
        };
        Ok(Self {
            shared: Arc::new(Shared {
                set: Arc::new(RwLock::new(set)),
                db: Mutex::new(Db { conn, logged }),
                epoch,
                genesis,
                alerts: Mutex::new(alerts),
                dir: data_dir.to_path_buf(),
            }),
        })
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
    /// newly stored: the object and the waiting ones it unlocked. An
    /// object that waits for its signer is kept on disk as waiting.
    pub fn insert_from(&self, obj: SignedObject, from: Source) -> Result<Vec<Oid>, TrustError> {
        let mut set = self.write();
        let r = set.insert_from(obj.clone(), from)?;
        let mut db = self.db();
        match r {
            Inserted::Stored { oid, also, .. } => {
                let mut stored = vec![oid];
                stored.extend(also);
                record(&mut db, &set, &stored)?;
                Ok(stored)
            }
            Inserted::Pending => {
                let removes = removes_trust(obj.object_type());
                db.conn.execute(
                    "INSERT OR IGNORE INTO pending (oid, removes_trust, bytes) VALUES (?1, ?2, ?3)",
                    params![obj.oid().0.to_vec(), removes, obj.encode()],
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
    /// 5). Returns their oids.
    pub fn sweep(&self) -> Result<Vec<Oid>, TrustError> {
        let set = self.read();
        let mut db = self.db();
        let new: Vec<Oid> = set
            .objects()
            .into_iter()
            .map(SignedObject::oid)
            .filter(|o| !db.logged.contains(o))
            .collect();
        if !new.is_empty() {
            record(&mut db, &set, &new)?;
        }
        Ok(new)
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
    /// with another `log_epoch` means from the start.
    pub fn delta(&self, since: Option<([u8; 8], u64)>, classes: u64, max_bytes: usize) -> Delta {
        let epoch = self.shared.epoch;
        let mut after = match since {
            Some((e, s)) if e == epoch => s,
            _ => 0,
        };
        let db = self.db();
        let mut objects = Vec::new();
        let mut bytes = 0usize;
        loop {
            let rows: Vec<(u64, u16, Vec<u8>)> = db
                .conn
                .prepare_cached(
                    "SELECT seq, t, bytes FROM log WHERE seq > ?1 ORDER BY seq LIMIT 128",
                )
                .and_then(|mut q| {
                    q.query_map([after as i64], |r| {
                        Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?))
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
            for (seq, t, b) in rows {
                let wanted = ObjectType::from_code(u64::from(t))
                    .map(|t| class_of(t) & classes != 0)
                    .unwrap_or(false);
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

    /// After a complete trust sync: ends kit key 9's hold for every subject
    /// whose Revocation (or suspension vote) the store now holds, and keeps
    /// it, on disk too, for the rest. A sync with a peer that does not hold
    /// them (another joiner) ends nothing. True if the hold changed.
    pub fn end_hold_after_sync(&self) -> Result<bool, TrustError> {
        let mut set = self.write();
        let held = set.withheld();
        if held.is_empty() {
            return Ok(false);
        }
        let brought: HashSet<Kid> = set
            .objects()
            .into_iter()
            .filter(|o| removes_trust(o.object_type()))
            .filter_map(|o| match set.get(&o.oid()).map(|s| &s.body) {
                Some(Body::Revocation(r)) => Some(r.subject),
                Some(Body::SuspensionVote(v)) => Some(v.subject),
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
        self.db().conn.execute(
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
        self.sweep()?;
        let mut set = self.write();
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
        let mut db = self.db();
        {
            let tx = db
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            for o in &drop {
                tx.execute("DELETE FROM log WHERE oid = ?1", [o.0.to_vec()])?;
            }
            tx.commit()?;
        }
        for o in &drop {
            db.logged.remove(o);
        }
        // The trust set has no removal: build it again from what is kept,
        // in log order, with the waiting objects and the same hold.
        let mut fresh = TrustSet::new(self.shared.genesis.clone())?;
        load_rows(&db.conn, &mut fresh)?;
        fresh.end_withheld();
        fresh.hold_withheld(&set.withheld());
        *set = fresh;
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
    /// closes its session at once).
    pub fn not_allied(&self, peers: &[Kid], tau_ms: u64) -> Vec<(Kid, u32)> {
        let set = self.read();
        let j = set.judge(tau_ms, ClockState::Synced);
        peers
            .iter()
            .filter_map(|p| {
                let st = j.node(p);
                st.refusal_code().map(|c| (*p, c as u32))
            })
            .collect()
    }
}

/// Appends `oids`, which `set` holds, to the log, and takes them out of the
/// waiting rows.
fn record(db: &mut Db, set: &TrustSet, oids: &[Oid]) -> Result<(), TrustError> {
    let tx = db
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    for oid in oids {
        let Some(s) = set.get(oid) else { continue };
        tx.execute(
            "INSERT OR IGNORE INTO log (oid, t, bytes) VALUES (?1, ?2, ?3)",
            params![oid.0.to_vec(), s.obj.object_type().code(), s.obj.encode()],
        )?;
        tx.execute("DELETE FROM pending WHERE oid = ?1", [oid.0.to_vec()])?;
    }
    tx.commit()?;
    db.logged.extend(oids.iter().copied());
    Ok(())
}

/// Inserts the log, in order, then the waiting rows, into `set`.
fn load_rows(conn: &Connection, set: &mut TrustSet) -> Result<(), TrustError> {
    for sql in [
        "SELECT bytes FROM log ORDER BY seq",
        "SELECT bytes FROM pending ORDER BY rowid",
    ] {
        let mut q = conn.prepare(sql)?;
        let rows: Vec<Vec<u8>> = q
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for b in rows {
            // What no longer verifies (it should all) is simply not held.
            let _ = set.insert_bytes(&b, Source::Local);
        }
    }
    Ok(())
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
