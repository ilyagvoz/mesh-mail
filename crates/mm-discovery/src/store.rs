//! What discovery keeps on disk (design §18.1 `discovery`, §7.3, row 36):
//! the current and previous key with their epochs, when the current one
//! began, when the previous one was replaced (it is kept until
//! `keep_previous` after that), when a key from a peer was last adopted,
//! the planned rotation (time and baseline), the revocations and
//! suspensions the node has acted on, by object id, and the nodes they
//! name that it treats as removed and has acted on.
//!
//! One SQLite file, `discovery.db`, beside the node's own (`node.db`,
//! `trust.db`). A node loads it at start, so a restart between learning
//! of a revocation and rotating still rotates, a key held above the epoch
//! cap stays held over, and the adoption gap and the 30-day rotation run
//! on from where they were. Every change is written with
//! `synchronous = FULL` before the new key is handed on.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use mm_admission::NodeId;
use mm_admission::beacon::DiscKey;
use mm_admission::ids::Kid;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::keys::RingParts;

/// The file discovery keeps in the node's data directory.
pub const FILE_NAME: &str = "discovery.db";

/// 2 added `discovery_removed`.
const SCHEMA_VERSION: i64 = 2;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS discovery (
    -- One row.
    id INTEGER PRIMARY KEY CHECK (id = 1),
    -- The newest key; null while the node holds none.
    cur_epoch INTEGER,
    cur_key BLOB,
    began_ms INTEGER,
    -- The key it replaced, and when (kept until keep_previous after).
    prev_epoch INTEGER,
    prev_key BLOB,
    prev_replaced_ms INTEGER,
    -- When a key from a peer was last adopted (the adoption gap).
    adopted_ms INTEGER,
    -- The planned rotation: when, and its baseline epoch.
    rotate_at_ms INTEGER,
    rotate_baseline INTEGER
);
-- The revocations and suspension votes acted on, by object id: one that
-- the trust store holds and this table lacks is news, and plans a
-- rotation (§7.3).
CREATE TABLE IF NOT EXISTS discovery_acted (
    oid BLOB PRIMARY KEY
);
-- The nodes those name that are not allied, acted on, by node id: one
-- that the trust store shows so and this table lacks is news, and plans a
-- rotation (§7.3), as when a Revocation stored earlier gets its power.
CREATE TABLE IF NOT EXISTS discovery_removed (
    node BLOB PRIMARY KEY
);
";

#[derive(Debug)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "discovery store: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Discovery's state as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    /// None while the node holds no key.
    pub ring: Option<RingParts>,
    /// The planned rotation: (time in ms, baseline epoch).
    pub rotation: Option<(u64, u32)>,
    /// The revocations and suspension votes acted on, by object id.
    pub acted: BTreeSet<[u8; 32]>,
    /// The nodes treated as removed and acted on; None in a store kept
    /// before schema 2, which did not keep them (the next start takes
    /// those removed then as no news).
    pub removed: Option<BTreeSet<NodeId>>,
}

/// Discovery's database.
#[derive(Debug)]
pub struct KeyStore {
    conn: Connection,
    /// Whether `discovery_removed` holds what was acted on: false in a
    /// store kept by schema 1, until the first save.
    keeps_removed: bool,
}

fn key_of(epoch: Option<u32>, key: Option<Vec<u8>>) -> Result<Option<DiscKey>> {
    match (epoch, key) {
        (None, None) => Ok(None),
        (Some(epoch), Some(key)) => {
            let len = key.len();
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| StoreError(format!("a stored key of {len} bytes where 32 belong")))?;
            Ok(Some(DiscKey { epoch, key }))
        }
        _ => Err(StoreError(
            "a stored key without its epoch, or the other way round".into(),
        )),
    }
}

impl KeyStore {
    /// Opens (creating if needed) `discovery.db` in `data_dir`.
    pub fn open_in(data_dir: &Path) -> Result<Self> {
        Self::open(&data_dir.join(FILE_NAME))
    }

    /// Opens (creating if needed) the database at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// A private in-memory database, for tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let keeps_removed = version != 1;
        if version > SCHEMA_VERSION {
            return Err(StoreError(format!(
                "database schema {version} is newer than this node ({SCHEMA_VERSION})"
            )));
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        // A schema 1 store stays at 1 until its first save fills
        // `discovery_removed`: a start that stops before then (a crash, or
        // a failed write) leaves it to be taken up as schema 1 again.
        // A store already at this version writes nothing here, so a node
        // restarted on a full disk still opens it.
        if keeps_removed && version != SCHEMA_VERSION {
            tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        }
        tx.commit()?;
        Ok(Self {
            conn,
            keeps_removed,
        })
    }

    /// What was stored, or `None` on a node's first start.
    pub fn load(&self) -> Result<Option<Saved>> {
        type Row = (
            Option<u32>,
            Option<Vec<u8>>,
            Option<u64>,
            Option<u32>,
            Option<Vec<u8>>,
            Option<u64>,
            Option<u64>,
            Option<u64>,
            Option<u32>,
        );
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT cur_epoch, cur_key, began_ms, prev_epoch, prev_key, prev_replaced_ms,
                        adopted_ms, rotate_at_ms, rotate_baseline
                 FROM discovery WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((ce, ck, began, pe, pk, replaced, adopted, at, baseline)) = row else {
            return Ok(None);
        };
        let ring = match key_of(ce, ck)? {
            None if began.is_some()
                || pe.is_some()
                || pk.is_some()
                || replaced.is_some()
                || adopted.is_some() =>
            {
                return Err(StoreError("a stored ring without its current key".into()));
            }
            None => None,
            Some(current) => {
                let began_ms =
                    began.ok_or_else(|| StoreError("a stored key without its start".into()))?;
                let previous = match (key_of(pe, pk)?, replaced) {
                    (None, _) => None,
                    (Some(k), Some(t)) => Some((k, t)),
                    (Some(_), None) => {
                        return Err(StoreError(
                            "a stored previous key without its replacement time".into(),
                        ));
                    }
                };
                Some(RingParts {
                    current,
                    began_ms,
                    previous,
                    adopted_ms: adopted,
                })
            }
        };
        let rotation = match (at, baseline) {
            (Some(at), Some(b)) => Some((at, b)),
            (None, None) => None,
            _ => {
                return Err(StoreError(
                    "a stored rotation without its time or its baseline".into(),
                ));
            }
        };
        let mut acted = BTreeSet::new();
        let mut q = self.conn.prepare("SELECT oid FROM discovery_acted")?;
        for oid in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let oid = oid?;
            let len = oid.len();
            acted.insert(oid.try_into().map_err(|_| {
                StoreError(format!("a stored object id of {len} bytes where 32 belong"))
            })?);
        }
        let removed = if self.keeps_removed {
            let mut removed = BTreeSet::new();
            let mut q = self.conn.prepare("SELECT node FROM discovery_removed")?;
            for node in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
                let node = node?;
                let len = node.len();
                removed.insert(Kid(node.try_into().map_err(|_| {
                    StoreError(format!("a stored node id of {len} bytes where 32 belong"))
                })?));
            }
            Some(removed)
        } else {
            None
        };
        Ok(Some(Saved {
            ring,
            rotation,
            acted,
            removed,
        }))
    }

    /// Replaces what is stored, in one transaction.
    pub fn save(&mut self, s: &Saved) -> Result<()> {
        let ring = s.ring.as_ref();
        let cur = ring.map(|r| &r.current);
        let prev = ring.and_then(|r| r.previous.as_ref());
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO discovery (id, cur_epoch, cur_key, began_ms, prev_epoch,
                 prev_key, prev_replaced_ms, adopted_ms, rotate_at_ms, rotate_baseline)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                cur.map(|k| k.epoch),
                cur.map(|k| k.key.to_vec()),
                ring.map(|r| r.began_ms),
                prev.map(|(k, _)| k.epoch),
                prev.map(|(k, _)| k.key.to_vec()),
                prev.map(|(_, t)| *t),
                ring.and_then(|r| r.adopted_ms),
                s.rotation.map(|(at, _)| at),
                s.rotation.map(|(_, b)| b),
            ],
        )?;
        tx.execute("DELETE FROM discovery_acted", [])?;
        {
            let mut ins = tx.prepare("INSERT INTO discovery_acted (oid) VALUES (?1)")?;
            for oid in &s.acted {
                ins.execute([oid.as_slice()])?;
            }
        }
        tx.execute("DELETE FROM discovery_removed", [])?;
        {
            let mut ins = tx.prepare("INSERT INTO discovery_removed (node) VALUES (?1)")?;
            for node in s.removed.iter().flatten() {
                ins.execute([node.0.as_slice()])?;
            }
        }
        if !self.keeps_removed {
            tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        }
        tx.commit()?;
        self.keeps_removed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(epoch: u32, b: u8) -> DiscKey {
        DiscKey {
            epoch,
            key: [b; 32],
        }
    }

    fn full() -> Saved {
        Saved {
            ring: Some(RingParts {
                current: key(u32::MAX, 7),
                began_ms: 1_800_000_000_000,
                previous: Some((key(41, 3), 1_799_000_000_000)),
                adopted_ms: Some(1_799_500_000_000),
            }),
            rotation: Some((1_800_000_600_000, u32::MAX)),
            acted: [[1; 32], [2; 32], [3; 32]].into(),
            removed: Some([Kid([5; 32])].into()),
        }
    }

    #[test]
    fn nothing_is_stored_on_a_first_start() {
        let s = KeyStore::open_in_memory().unwrap();
        assert_eq!(s.load().unwrap(), None);
    }

    #[test]
    fn every_field_survives_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = KeyStore::open_in(dir.path()).unwrap();
        s.save(&full()).unwrap();
        drop(s);
        let s = KeyStore::open_in(dir.path()).unwrap();
        assert_eq!(s.load().unwrap(), Some(full()));
        // The last save wins, nulls included.
        let mut s = s;
        let bare = Saved {
            ring: Some(RingParts {
                current: key(2, 9),
                began_ms: 5,
                previous: None,
                adopted_ms: None,
            }),
            rotation: None,
            acted: BTreeSet::new(),
            removed: Some(BTreeSet::new()),
        };
        s.save(&bare).unwrap();
        assert_eq!(s.load().unwrap(), Some(bare));
        let none = Saved {
            ring: None,
            rotation: None,
            acted: [[4; 32]].into(),
            removed: Some([Kid([6; 32]), Kid([7; 32])].into()),
        };
        s.save(&none).unwrap();
        assert_eq!(s.load().unwrap(), Some(none));
    }

    #[test]
    fn a_corrupt_row_is_an_error_not_a_made_up_key() {
        let s = KeyStore::open_in_memory().unwrap();
        s.conn
            .execute(
                "INSERT INTO discovery (id, cur_epoch, cur_key, began_ms)
                 VALUES (1, 3, x'0102', 0)",
                [],
            )
            .unwrap();
        assert!(s.load().is_err());
        s.conn
            .execute(
                "UPDATE discovery SET cur_key = zeroblob(32), rotate_at_ms = 5",
                [],
            )
            .unwrap();
        assert!(s.load().is_err(), "a rotation without its baseline");
        s.conn
            .execute("UPDATE discovery SET rotate_baseline = 3", [])
            .unwrap();
        assert!(s.load().unwrap().is_some());
        s.conn
            .execute(
                "UPDATE discovery SET cur_epoch = NULL, cur_key = NULL, began_ms = NULL,
                 prev_epoch = 2, prev_key = zeroblob(32), prev_replaced_ms = 1",
                [],
            )
            .unwrap();
        assert!(s.load().is_err(), "a previous key without a current one");
        s.conn
            .execute(
                "UPDATE discovery SET prev_epoch = NULL, prev_key = NULL, prev_replaced_ms = NULL",
                [],
            )
            .unwrap();
        assert!(s.load().unwrap().is_some());
        s.conn
            .execute("INSERT INTO discovery_acted (oid) VALUES (x'01')", [])
            .unwrap();
        assert!(s.load().is_err(), "a short object id");
        s.conn.execute("DELETE FROM discovery_acted", []).unwrap();
        s.conn
            .execute("INSERT INTO discovery_removed (node) VALUES (x'01')", [])
            .unwrap();
        assert!(s.load().is_err(), "a short node id");
    }

    #[test]
    fn a_newer_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version = 3")
            .unwrap();
        assert!(KeyStore::open(&path).is_err());
    }

    /// A store kept by schema 1 opens as schema 2 with everything it kept,
    /// and no removed nodes acted on yet (None, not an empty set), until
    /// the first save.
    #[test]
    fn a_schema_1_store_opens_without_removed_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let c = Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE discovery (id INTEGER PRIMARY KEY CHECK (id = 1), cur_epoch INTEGER,
                 cur_key BLOB, began_ms INTEGER, prev_epoch INTEGER, prev_key BLOB,
                 prev_replaced_ms INTEGER, adopted_ms INTEGER, rotate_at_ms INTEGER,
                 rotate_baseline INTEGER);
             CREATE TABLE discovery_acted (oid BLOB PRIMARY KEY);
             INSERT INTO discovery (id, cur_epoch, cur_key, began_ms)
                 VALUES (1, 4, zeroblob(32), 9);
             INSERT INTO discovery_acted (oid) VALUES (zeroblob(32));
             PRAGMA user_version = 1;",
        )
        .unwrap();
        drop(c);
        let version = |s: &KeyStore| -> i64 {
            s.conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap()
        };
        let s = KeyStore::open(&path).unwrap();
        assert_eq!(version(&s), 1, "not moved on before the first save");
        drop(s);
        let mut s = KeyStore::open(&path).unwrap();
        assert_eq!(version(&s), 1, "nor at a start that saved nothing");
        let mut saved = s.load().unwrap().unwrap();
        assert_eq!(saved.ring.as_ref().unwrap().current, key(4, 0));
        assert_eq!(saved.acted, [[0; 32]].into());
        assert_eq!(saved.removed, None);
        saved.removed = Some(BTreeSet::new());
        s.save(&saved).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION, "moved on by the first save");
        drop(s);
        let s = KeyStore::open(&path).unwrap();
        assert_eq!(version(&s), SCHEMA_VERSION);
        assert_eq!(
            s.load().unwrap(),
            Some(saved),
            "kept from the first save on"
        );
    }
}
