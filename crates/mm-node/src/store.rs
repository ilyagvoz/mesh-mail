//! The node's on-disk store: one SQLite database in WAL mode (design §18.1).
//!
//! Every write that takes responsibility for an item (receiving it, filing
//! it, the custody it makes us owe) commits with `synchronous = FULL`
//! before anything is sent about it, so custody is never claimed for an
//! item that a crash could lose. A node restarted from disk finds its
//! queue, its owed custody and its half-fetched chunks where it left them.

use std::fmt;
use std::path::Path;

use mm_net::{NodeId, PeerId};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::chunks::{CHUNK_TAG, ChunkId, ChunkRef, Root, chunk_id, merkle_root};
use crate::item::{Bounce, ItemId, ItemKind, ItemMeta, MailboxId};
use crate::rate::PeerRate;

/// Item states (design §10.9, condensed).
pub mod state {
    /// Stored, waiting for its chunks; no custody given yet.
    pub const NEED_CHUNKS: u8 = 1;
    /// Held, waiting for a next hop.
    pub const QUEUED: u8 = 2;
    /// Offered or transferred to `handed_to`; waiting for its custody.
    pub const HANDED: u8 = 3;
    /// At the origin only: custody handed on, waiting for acceptance.
    pub const AWAITING_ACCEPT: u8 = 4;
}

/// The mailbox that items naming none are filed into.
pub const NODE_MAILBOX: MailboxId = [0; 16];

#[derive(Debug)]
pub struct StoreError {
    what: String,
    full: bool,
}

impl StoreError {
    pub fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            full: false,
        }
    }

    /// What went wrong.
    pub fn message(&self) -> &str {
        &self.what
    }

    /// The disk (or the database's size limit) was full: nothing of the
    /// failed write was kept, and the same write may succeed once space
    /// returns. A node answers busy for it, not "internal error".
    pub fn disk_full(&self) -> bool {
        self.full
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store: {}", self.what)
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self {
            full: e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            what: e.to_string(),
        }
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Runs `PRAGMA integrity_check` on `conn`: `Ok` if it finds nothing.
pub fn integrity_check(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA integrity_check")?;
    let found: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?;
    if found == ["ok"] {
        Ok(())
    } else {
        Err(StoreError::new(format!(
            "integrity check: {}",
            found.join("; ")
        )))
    }
}

/// What the node knows of an item id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    Unknown,
    /// Filed here, at its destination.
    Filed,
    /// Known to have been accepted at its destination (delivered set).
    Delivered,
    /// In the queue in this state.
    Item {
        state: u8,
        is_origin: bool,
    },
}

/// A queued copy: its bytes, the path it took so far, its remaining hop
/// budget, and the neighbour it came from (none for our own).
pub type QueuedCopy = (Vec<u8>, Vec<NodeId>, u32, Option<NodeId>);

/// A queued item, as offers need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedItem {
    pub eid: ItemId,
    pub kind: ItemKind,
    pub size: usize,
    pub prio: u8,
    pub dest: NodeId,
    pub path: Vec<NodeId>,
    pub budget: u32,
    pub created_ms: u64,
}

/// One entry in a mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiledEntry {
    pub seq: u64,
    pub eid: ItemId,
    pub filed_ms: u64,
    pub body: Vec<u8>,
}

/// An item's state, for status queries and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemView {
    pub state: u8,
    pub is_origin: bool,
    pub handed_to: Option<NodeId>,
    pub attempts: u32,
}

/// What is known of a chunked object's manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManifestInfo {
    pub chunk_size: u64,
    pub total: u64,
    /// Chunk ids held so far, from index 0.
    pub have: u64,
    pub complete: bool,
}

/// What an owner has sent of an object it uploads (see
/// [`Store::owned_chunks`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnedChunks {
    /// Indexes of chunks whose bytes the owner sent.
    pub held: Vec<u64>,
    /// The others, with the bytes held of each.
    pub partial: Vec<(u64, u64)>,
}

/// What became of a piece of a mailbox's upload
/// ([`Store::put_owned_piece`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedPiece {
    /// Taken or ignored, as [`Store::put_piece`] answers: the bytes now
    /// held of the chunk, or `None` if the piece was ignored.
    Held(Option<u64>),
    /// Refused: it would take the bytes the mailbox's staged uploads hold
    /// past its quota. Nothing changed.
    OverQuota,
}

/// A chunk still to fetch: its index, id and the bytes already held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingChunk {
    pub index: u64,
    pub id: ChunkId,
    pub have: u64,
}

/// What the store remembers of a peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerRow {
    pub srtt_ms: Option<u64>,
    pub backoff: u32,
}

/// Outcome of filing an item here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Filing {
    /// Newly filed anywhere (a mail's first mailbox entry, a receipt's
    /// first delivery).
    pub newly: bool,
    /// For a receipt: origin copies its acceptances ended, in the same
    /// transaction as the filing.
    pub accepted: usize,
}

/// Outcome of a custody notice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodyOutcome {
    /// Copies deleted: someone else holds them now.
    pub dropped: usize,
    /// Origin copies now waiting for acceptance.
    pub awaiting: usize,
}

/// 2: `delivered.acceptance` (design v1.4 §10.7).
/// 3: `custody_owed.ttl_ms` (custody owed is kept to the item's ttl + 30 d).
/// 4: `peer_rates` (each peer link's rate estimate, design §14.6, row 44).
/// 5: `staged_uploads` (device uploads no message names yet, §11.6 item 8).
const SCHEMA_VERSION: i64 = 5;

/// Partial manifests kept aside per root for fetches whose items state
/// other counts (see [`Store::put_manifest_page`]). With the one in
/// `manifests`, a root holds partial pages for at most this many + 1 counts,
/// each of at most its count's ids, which the node bounds by
/// `max_message_bytes` (design §11.6).
pub const MAX_PARKED_MANIFESTS: usize = 3;

/// How long past an item's ttl custody owed for it is still sent: as long
/// as the sender keeps custody receipts (design §10.4, "TTL plus 30 days").
const CUSTODY_KEEP_MS: u64 = 30 * 24 * 3600 * 1000;

/// What one id of a chunk list costs to keep, counted toward an upload's
/// room (its row and index entry, rounded up).
pub const LIST_ENTRY_BYTES: u64 = 64;

/// What a mailbox's staged uploads take of its quota (see `staged_uploads`).
const STAGED_SUM: &str =
    "SELECT COALESCE(SUM(MAX(bytes, reserved)), 0) FROM staged_uploads WHERE owner = ?1";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS items (
    eid BLOB PRIMARY KEY,
    bytes BLOB NOT NULL,
    kind INTEGER NOT NULL,
    origin BLOB NOT NULL,
    dest BLOB NOT NULL,
    prio INTEGER NOT NULL,
    ttl_ms INTEGER NOT NULL,
    size INTEGER NOT NULL,
    state INTEGER NOT NULL,
    budget INTEGER NOT NULL,
    path BLOB NOT NULL,
    is_origin INTEGER NOT NULL,
    from_peer BLOB,
    chunk_source BLOB,
    handed_to BLOB,
    handed_at_ms INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_ms INTEGER NOT NULL DEFAULT 0,
    e2e_deadline_ms INTEGER,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS items_by_state ON items(state, next_attempt_ms);
CREATE TABLE IF NOT EXISTS item_chunks (
    eid BLOB NOT NULL,
    root BLOB NOT NULL,
    PRIMARY KEY (eid, root)
);
CREATE INDEX IF NOT EXISTS item_chunks_by_root ON item_chunks(root);
CREATE TABLE IF NOT EXISTS custody (
    eid BLOB NOT NULL,
    direction INTEGER NOT NULL,
    peer BLOB NOT NULL,
    at_ms INTEGER NOT NULL,
    PRIMARY KEY (eid, direction, peer)
);
CREATE TABLE IF NOT EXISTS custody_owed (
    peer BLOB NOT NULL,
    eid BLOB NOT NULL,
    since_ms INTEGER NOT NULL,
    -- The item's ttl, when known: the debt is kept until 30 days after it.
    ttl_ms INTEGER,
    PRIMARY KEY (peer, eid)
);
CREATE TABLE IF NOT EXISTS manifests (
    root BLOB PRIMARY KEY,
    chunk_size INTEGER NOT NULL,
    total INTEGER NOT NULL,
    complete INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS manifest_chunks (
    root BLOB NOT NULL,
    idx INTEGER NOT NULL,
    chunk_id BLOB NOT NULL,
    PRIMARY KEY (root, idx)
);
CREATE INDEX IF NOT EXISTS manifest_chunks_by_id ON manifest_chunks(chunk_id);
CREATE TABLE IF NOT EXISTS chunks (
    chunk_id BLOB PRIMARY KEY,
    data BLOB NOT NULL
);
-- Chunked objects kept for an owner (a mailbox that uploaded the object
-- or had it filed), whatever items still reference them: garbage
-- collection skips a pinned root, and a device may read only what its
-- mailbox pinned.
CREATE TABLE IF NOT EXISTS blob_pins (
    root BLOB NOT NULL,
    owner BLOB NOT NULL,
    PRIMARY KEY (root, owner)
);
-- A device upload whose chunk list is whole and checked, for the mailbox
-- uploading it, until that mailbox has sent the bytes of every chunk:
-- then the root is pinned for it and the row goes.
CREATE TABLE IF NOT EXISTS blob_uploads (
    root BLOB NOT NULL,
    owner BLOB NOT NULL,
    PRIMARY KEY (root, owner)
);
-- Chunks whose bytes an owner (a mailbox) sent itself in an upload. The
-- `chunks` table is shared by id across objects, so knowing an id proves
-- nothing: an upload counts a chunk as the mailbox's only once its bytes
-- came from it.
-- A device upload that no message names yet, for the mailbox (`owner`)
-- uploading it: from its checked chunk list until a Submit names it or a
-- filing pins it. It counts toward the mailbox's upload quota as the
-- larger of `bytes`, what the mailbox has sent of it (once whole, what
-- the object holds), and `reserved`, what it may need, held from its start
-- until it is whole, so an upload once begun always has room to finish.
-- `touched_ms` is the mailbox's last progress on any of its uploads (a
-- chunk list or a whole chunk taken); staged uploads with none for the
-- grace time are collected: the pin or upload ends, and the chunks go
-- unless something else references them.
CREATE TABLE IF NOT EXISTS staged_uploads (
    root BLOB NOT NULL,
    owner BLOB NOT NULL,
    bytes INTEGER NOT NULL,
    reserved INTEGER NOT NULL,
    touched_ms INTEGER NOT NULL,
    PRIMARY KEY (root, owner)
);
CREATE INDEX IF NOT EXISTS staged_uploads_by_owner ON staged_uploads(owner);
CREATE INDEX IF NOT EXISTS staged_uploads_by_touch ON staged_uploads(touched_ms);
CREATE TABLE IF NOT EXISTS chunk_owners (
    owner BLOB NOT NULL,
    chunk_id BLOB NOT NULL,
    PRIMARY KEY (owner, chunk_id)
);
CREATE TABLE IF NOT EXISTS chunk_parts (
    root BLOB NOT NULL,
    idx INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (root, idx)
);
-- Partial manifests kept aside: pages fetched for items that state
-- another count for a root than the partial manifest in `manifests`, so
-- fetches whose items state different counts don't wipe each other's
-- pages (design §11.6 item 4). At most MAX_PARKED_MANIFESTS per root;
-- `parked` orders them by when each last had ids added, and the least
-- recent goes first.
CREATE TABLE IF NOT EXISTS parked_manifests (
    root BLOB NOT NULL,
    total INTEGER NOT NULL,
    chunk_size INTEGER NOT NULL,
    parked INTEGER NOT NULL,
    PRIMARY KEY (root, total)
);
CREATE TABLE IF NOT EXISTS parked_manifest_ids (
    root BLOB NOT NULL,
    total INTEGER NOT NULL,
    idx INTEGER NOT NULL,
    chunk_id BLOB NOT NULL,
    PRIMARY KEY (root, total, idx)
);
CREATE TABLE IF NOT EXISTS mailboxes (
    mailbox BLOB PRIMARY KEY,
    next_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mailbox_log (
    mailbox BLOB NOT NULL,
    seq INTEGER NOT NULL,
    eid BLOB NOT NULL,
    filed_ms INTEGER NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (mailbox, seq),
    UNIQUE (eid, mailbox)
);
CREATE TABLE IF NOT EXISTS delivered (
    eid_prefix BLOB PRIMARY KEY,
    expires_ms INTEGER NOT NULL,
    -- The acceptance (receipt) bytes that put the entry here; null for a
    -- receipt's own id (receipts are not acknowledged).
    acceptance BLOB
);
CREATE TABLE IF NOT EXISTS peers (
    node_id BLOB PRIMARY KEY,
    srtt_ms INTEGER,
    backoff INTEGER NOT NULL DEFAULT 0
);
-- Mail filed here whose acceptance is not queued yet: noted in the
-- filing's own transaction and cleared once it is, so a crash between the
-- two still sends it (design §18.1).
CREATE TABLE IF NOT EXISTS unsent_acceptances (
    eid BLOB PRIMARY KEY,
    since_ms INTEGER NOT NULL
);
-- Receipts filed here whose content the codec has not filed yet (in the
-- senders' logs, for the real codec): noted in the filing's own
-- transaction with their bytes, which nothing else keeps, and cleared once
-- the codec has filed them, so a crash or a failed write in between is
-- tried again by housekeeping. Dropped an hour past the receipt's ttl.
CREATE TABLE IF NOT EXISTS unfiled_receipts (
    eid BLOB PRIMARY KEY,
    bytes BLOB NOT NULL,
    expires_ms INTEGER NOT NULL,
    since_ms INTEGER NOT NULL
);
-- Each peer link's rate estimate (design §14.6, §18.1 peers row): the
-- estimate with its times, a held one-sample value, the rate the peer last
-- stated with its time, the path floor and the host last dialled, and the
-- probe wait with the last probe. Times are node-clock milliseconds.
CREATE TABLE IF NOT EXISTS peer_rates (
    node_id BLOB PRIMARY KEY,
    est REAL,
    est_at INTEGER NOT NULL DEFAULT 0,
    est_since INTEGER NOT NULL DEFAULT 0,
    held REAL,
    stated INTEGER,
    stated_at INTEGER NOT NULL DEFAULT 0,
    floor_us INTEGER,
    last_host TEXT,
    last_probe INTEGER,
    probe_wait_ms INTEGER NOT NULL DEFAULT 0
);
";

fn path_bytes(path: &[NodeId]) -> Vec<u8> {
    path.iter().flat_map(|n| n.0).collect()
}

fn path_from(bytes: &[u8]) -> Vec<NodeId> {
    bytes
        .chunks_exact(32)
        .map(|c| PeerId(c.try_into().expect("32 bytes")))
        .collect()
}

fn id32(v: Vec<u8>) -> [u8; 32] {
    let mut out = [0u8; 32];
    if v.len() == 32 {
        out.copy_from_slice(&v);
    }
    out
}

fn prefix(eid: &ItemId) -> &[u8] {
    &eid.0[..16]
}

/// The node's database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens (creating if needed) the database at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    /// A private in-memory database, for unit tests.
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    /// SQLite's integrity check: `Ok` if the database is sound.
    pub fn integrity_check(&self) -> Result<()> {
        integrity_check(&self.conn)
    }

    fn init(mut conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StoreError::new(format!(
                "database schema {version} is newer than this node ({SCHEMA_VERSION})"
            )));
        }
        // Schema, migration and version in one transaction: a crash leaves
        // the old version or the new one, never a half-migrated store.
        // Immediate: take the write lock up front, so the busy timeout
        // waits out a previous run's connection that is still closing.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        let has_acceptance: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('delivered') WHERE name = 'acceptance')",
            [],
            |r| r.get(0),
        )?;
        if !has_acceptance {
            tx.execute_batch("ALTER TABLE delivered ADD COLUMN acceptance BLOB")?;
        }
        let has_owed_ttl: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('custody_owed') WHERE name = 'ttl_ms')",
            [],
            |r| r.get(0),
        )?;
        if !has_owed_ttl {
            tx.execute_batch("ALTER TABLE custody_owed ADD COLUMN ttl_ms INTEGER")?;
        }
        if version < 5 {
            // Uploads under way from before staging: unsent for certain, so
            // staged from now, with their room held as for a new one. One
            // its mailbox also had pinned (a filing pinned it, which then
            // left the upload row) is named, and stays so. A finished upload
            // from then cannot be told from a named one and is kept.
            tx.execute_batch(
                "INSERT OR IGNORE INTO staged_uploads (root, owner, bytes, reserved, touched_ms)
                 SELECT b.root, b.owner, 0,
                     COALESCE((SELECT m.total * (m.chunk_size + 16 + 64)
                               FROM manifests m WHERE m.root = b.root), 0),
                     CAST(strftime('%s', 'now') AS INTEGER) * 1000
                 FROM blob_uploads b
                 WHERE NOT EXISTS (SELECT 1 FROM blob_pins p
                                   WHERE p.root = b.root AND p.owner = b.owner)",
            )?;
        }
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        tx.commit()?;
        Ok(Self { conn })
    }

    fn tx(&mut self) -> Result<Transaction<'_>> {
        Ok(self.conn.transaction()?)
    }

    // ----- items -----

    /// What is known of `eid`.
    pub fn lookup(&self, eid: &ItemId) -> Result<Held> {
        if let Some((state, is_origin)) = self
            .conn
            .query_row(
                "SELECT state, is_origin FROM items WHERE eid = ?1",
                [&eid.0[..]],
                |r| Ok((r.get::<_, u8>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional()?
        {
            return Ok(Held::Item { state, is_origin });
        }
        let filed: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM mailbox_log WHERE eid = ?1)",
            [&eid.0[..]],
            |r| r.get(0),
        )?;
        if filed {
            return Ok(Held::Filed);
        }
        let delivered: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM delivered WHERE eid_prefix = ?1)",
            [prefix(eid)],
            |r| r.get(0),
        )?;
        Ok(if delivered {
            Held::Delivered
        } else {
            Held::Unknown
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_item(
        tx: &Transaction<'_>,
        eid: &ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        path: &[NodeId],
        budget: u32,
        state: u8,
        is_origin: bool,
        from: Option<NodeId>,
        e2e_deadline_ms: Option<u64>,
        now: u64,
    ) -> Result<bool> {
        let n = tx.execute(
            "INSERT OR IGNORE INTO items (eid, bytes, kind, origin, dest, prio, ttl_ms, size, state,
                budget, path, is_origin, from_peer, chunk_source, e2e_deadline_ms, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14, ?15)",
            params![
                &eid.0[..],
                bytes,
                meta.kind as u8,
                &meta.origin.0[..],
                &meta.dest.0[..],
                meta.prio,
                meta.ttl_ms,
                bytes.len() as u64,
                state,
                budget,
                path_bytes(path),
                is_origin,
                from.map(|f| f.0.to_vec()),
                e2e_deadline_ms,
                now,
            ],
        )?;
        if n == 1 {
            for c in &meta.chunks {
                tx.execute(
                    "INSERT OR IGNORE INTO item_chunks (eid, root) VALUES (?1, ?2)",
                    params![&eid.0[..], &c.root[..]],
                )?;
            }
        }
        Ok(n == 1)
    }

    /// Takes an item from a local sender: this node is its origin. False if
    /// it was already held (a resubmission is not a new item).
    pub fn insert_origin(
        &mut self,
        eid: &ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        budget: u32,
        e2e_deadline_ms: Option<u64>,
        now: u64,
    ) -> Result<bool> {
        let tx = self.tx()?;
        let new = Self::insert_item(
            &tx,
            eid,
            bytes,
            meta,
            &[],
            budget,
            state::QUEUED,
            true,
            None,
            e2e_deadline_ms,
            now,
        )?;
        tx.commit()?;
        Ok(new)
    }

    /// Stores an item a neighbour transferred. Without missing chunks it is
    /// queued and custody is owed to `from` in the same transaction; with
    /// missing chunks it waits for them and custody waits too. Returns
    /// false if it was already held (then custody is owed again, or the
    /// chunk source updated).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_received(
        &mut self,
        eid: &ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        path: &[NodeId],
        budget: u32,
        from: NodeId,
        need_chunks: bool,
        now: u64,
    ) -> Result<bool> {
        let tx = self.tx()?;
        let state = if need_chunks {
            state::NEED_CHUNKS
        } else {
            state::QUEUED
        };
        let new = Self::insert_item(
            &tx,
            eid,
            bytes,
            meta,
            path,
            budget,
            state,
            false,
            Some(from),
            None,
            now,
        )?;
        if !new {
            let held: Option<u8> = tx
                .query_row(
                    "SELECT state FROM items WHERE eid = ?1",
                    [&eid.0[..]],
                    |r| r.get(0),
                )
                .optional()?;
            if held == Some(state::NEED_CHUNKS) {
                tx.execute(
                    "UPDATE items SET chunk_source = ?2 WHERE eid = ?1",
                    params![&eid.0[..], &from.0[..]],
                )?;
            } else {
                Self::owe(&tx, from, &[*eid], now)?;
            }
        } else if !need_chunks {
            Self::owe(&tx, from, &[*eid], now)?;
        }
        tx.commit()?;
        Ok(new)
    }

    /// Files an item here, at its destination: one mailbox entry per named
    /// mailbox, at most once per (item, mailbox); records it as delivered;
    /// applies a receipt's acceptances; owes custody to `from`. All in one
    /// transaction: a crash leaves either none of it or all of it, so a
    /// receipt that is answered "have" later has always been applied.
    pub fn file(
        &mut self,
        eid: &ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        from: Option<NodeId>,
        now: u64,
    ) -> Result<Filing> {
        let tx = self.tx()?;
        let mut new = false;
        let mailboxes: Vec<MailboxId> = match (meta.kind, meta.mailboxes.is_empty()) {
            (ItemKind::Receipt, _) => Vec::new(),
            (ItemKind::Mail, true) => vec![NODE_MAILBOX],
            (ItemKind::Mail, false) => meta.mailboxes.clone(),
        };
        for mb in &mailboxes {
            new |= Self::file_entry(&tx, mb, eid, bytes, now)?;
        }
        let first_delivery = tx.execute(
            "INSERT OR IGNORE INTO delivered (eid_prefix, expires_ms) VALUES (?1, ?2)",
            params![prefix(eid), meta.ttl_ms],
        )? == 1;
        if meta.kind == ItemKind::Mail && new {
            tx.execute(
                "INSERT OR IGNORE INTO unsent_acceptances (eid, since_ms) VALUES (?1, ?2)",
                params![&eid.0[..], now],
            )?;
        }
        let mut accepted = 0;
        if meta.kind == ItemKind::Receipt {
            new = first_delivery;
            if first_delivery {
                tx.execute(
                    "INSERT OR IGNORE INTO unfiled_receipts (eid, bytes, expires_ms, since_ms)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![&eid.0[..], bytes, meta.ttl_ms, now],
                )?;
            }
            // Applied on every filing, not only the first: idempotent.
            accepted = Self::apply_accepts(&tx, bytes, meta)?;
        }
        for c in &meta.chunks {
            tx.execute(
                "INSERT OR IGNORE INTO item_chunks (eid, root) VALUES (?1, ?2)",
                params![&eid.0[..], &c.root[..]],
            )?;
        }
        // A copy waiting for chunks is now filed; the mailbox entry keeps
        // the chunk references alive.
        tx.execute("DELETE FROM items WHERE eid = ?1", [&eid.0[..]])?;
        if let Some(from) = from {
            Self::owe(&tx, from, &[*eid], now)?;
        }
        tx.commit()?;
        Ok(Filing {
            newly: new,
            accepted,
        })
    }

    /// Adds `bytes` to `mb`'s log under the next sequence number, once
    /// per (item, mailbox). True if added.
    fn file_entry(
        tx: &Transaction<'_>,
        mb: &MailboxId,
        eid: &ItemId,
        bytes: &[u8],
        now: u64,
    ) -> Result<bool> {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM mailbox_log WHERE eid = ?1 AND mailbox = ?2)",
            params![&eid.0[..], &mb[..]],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR IGNORE INTO mailboxes (mailbox, next_seq) VALUES (?1, 1)",
            [&mb[..]],
        )?;
        let seq: u64 = tx.query_row(
            "SELECT next_seq FROM mailboxes WHERE mailbox = ?1",
            [&mb[..]],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO mailbox_log (mailbox, seq, eid, filed_ms, body) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&mb[..], seq, &eid.0[..], now, bytes],
        )?;
        tx.execute(
            "UPDATE mailboxes SET next_seq = next_seq + 1 WHERE mailbox = ?1",
            [&mb[..]],
        )?;
        Ok(true)
    }

    /// The item's bytes and facts, if held in the queue.
    pub fn item(&self, eid: &ItemId) -> Result<Option<QueuedCopy>> {
        Ok(self
            .conn
            .query_row(
                "SELECT bytes, path, budget, from_peer FROM items WHERE eid = ?1",
                [&eid.0[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        path_from(&r.get::<_, Vec<u8>>(1)?),
                        r.get::<_, u32>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?.map(|v| PeerId(id32(v))),
                    ))
                },
            )
            .optional()?)
    }

    /// Queued items whose retry time has come, most urgent first: receipts,
    /// then priority-0 or small mail, then the rest (design §10.8), each
    /// class oldest first. An item waiting over `age_up_ms` moves up one
    /// class.
    pub fn queued(&self, now: u64, age_up_ms: u64) -> Result<Vec<QueuedItem>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT eid, kind, size, prio, dest, path, budget, created_ms FROM items
             WHERE state = ?1 AND next_attempt_ms <= ?2",
        )?;
        let mut items: Vec<QueuedItem> = stmt
            .query_map(params![state::QUEUED, now], |r| {
                Ok(QueuedItem {
                    eid: ItemId(id32(r.get(0)?)),
                    kind: ItemKind::from_u64(r.get(1)?).unwrap_or(ItemKind::Mail),
                    size: r.get::<_, u64>(2)? as usize,
                    prio: r.get(3)?,
                    dest: PeerId(id32(r.get(4)?)),
                    path: path_from(&r.get::<_, Vec<u8>>(5)?),
                    budget: r.get(6)?,
                    created_ms: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        let class = |i: &QueuedItem| {
            let base: u8 = match (i.kind, i.prio, i.size) {
                (ItemKind::Receipt, _, _) => 0,
                (_, 0, _) => 1,
                (_, _, s) if s <= 4096 => 1,
                _ => 2,
            };
            let aged = now.saturating_sub(i.created_ms) > age_up_ms;
            if aged { base.saturating_sub(1) } else { base }
        };
        items.sort_by_key(|i| (class(i), i.created_ms, i.eid));
        Ok(items)
    }

    /// Marks queued items as handed to `peer`, so no other neighbour is
    /// offered them meanwhile. Returns the ones claimed.
    pub fn claim(&mut self, eids: &[ItemId], peer: NodeId, now: u64) -> Result<Vec<ItemId>> {
        let tx = self.tx()?;
        let mut claimed = Vec::new();
        for eid in eids {
            let n = tx.execute(
                "UPDATE items SET state = ?3, handed_to = ?2, handed_at_ms = ?4
                 WHERE eid = ?1 AND state = ?5",
                params![&eid.0[..], &peer.0[..], state::HANDED, now, state::QUEUED],
            )?;
            if n == 1 {
                claimed.push(*eid);
            }
        }
        tx.commit()?;
        Ok(claimed)
    }

    /// Puts items handed to `peer` back in the queue, to retry from
    /// `retry_at_ms`. An item handed to another neighbour since (a stale
    /// claim was requeued and claimed again) stays with that one: a late
    /// failure of the old transfer must not offer it a second time.
    pub fn release(&mut self, eids: &[ItemId], peer: NodeId, retry_at_ms: u64) -> Result<()> {
        let tx = self.tx()?;
        for eid in eids {
            tx.execute(
                "UPDATE items SET state = ?2, handed_to = NULL, next_attempt_ms = ?3
                 WHERE eid = ?1 AND state = ?4 AND handed_to = ?5",
                params![
                    &eid.0[..],
                    state::QUEUED,
                    retry_at_ms,
                    state::HANDED,
                    &peer.0[..]
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// A new session with `peer`: everything handed to it and not yet in
    /// its custody is offered again (it answers "have" for what it holds).
    pub fn requeue_handed_to(&mut self, peer: NodeId) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE items SET state = ?2, handed_to = NULL, next_attempt_ms = 0
             WHERE state = ?3 AND handed_to = ?1",
            params![&peer.0[..], state::QUEUED, state::HANDED],
        )?)
    }

    /// Items handed out before `before_ms` with no custody since go back
    /// to the queue.
    pub fn requeue_stale_handed(&mut self, before_ms: u64) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE items SET state = ?1, handed_to = NULL, next_attempt_ms = 0
             WHERE state = ?2 AND handed_at_ms < ?3",
            params![state::QUEUED, state::HANDED, before_ms],
        )?)
    }

    /// `peer` took custody of `eids`. A relay's copies are deleted; the
    /// origin keeps its copy, now waiting for acceptance (design §10.4,
    /// §10.5), and so does an origin's receipt... which is never
    /// acknowledged, so it is deleted too.
    pub fn custody_received(
        &mut self,
        eids: &[ItemId],
        peer: NodeId,
        now: u64,
        e2e_ms: u64,
    ) -> Result<CustodyOutcome> {
        let tx = self.tx()?;
        let mut out = CustodyOutcome::default();
        for eid in eids {
            tx.execute(
                "INSERT OR IGNORE INTO custody (eid, direction, peer, at_ms) VALUES (?1, 1, ?2, ?3)",
                params![&eid.0[..], &peer.0[..], now],
            )?;
            let row: Option<(bool, u8, u8)> = tx
                .query_row(
                    "SELECT is_origin, kind, state FROM items WHERE eid = ?1",
                    [&eid.0[..]],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((is_origin, kind, st)) = row else {
                continue;
            };
            // Custody counts only from the neighbour the item was handed
            // to, or for an item back in the queue (custody owed from an
            // earlier session); never for an item handed to someone else.
            let handed_to: Option<Vec<u8>> = tx.query_row(
                "SELECT handed_to FROM items WHERE eid = ?1",
                [&eid.0[..]],
                |r| r.get(0),
            )?;
            let ok = match st {
                state::QUEUED => true,
                state::HANDED => handed_to.as_deref() == Some(&peer.0[..]),
                _ => false,
            };
            if !ok {
                continue;
            }
            if is_origin && kind == ItemKind::Mail as u8 {
                tx.execute(
                    "UPDATE items SET state = ?2, handed_to = ?3,
                        e2e_deadline_ms = COALESCE(e2e_deadline_ms, ?4)
                     WHERE eid = ?1",
                    params![
                        &eid.0[..],
                        state::AWAITING_ACCEPT,
                        &peer.0[..],
                        now + e2e_ms
                    ],
                )?;
                out.awaiting += 1;
            } else {
                Self::delete_item(&tx, eid)?;
                out.dropped += 1;
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// An acceptance (a receipt, `receipt` with its `meta`) passed
    /// through or reached this node: see [`Store::apply_accepts`].
    pub fn accepted(&mut self, receipt: &[u8], meta: &ItemMeta) -> Result<usize> {
        let tx = self.tx()?;
        let n = Self::apply_accepts(&tx, receipt, meta)?;
        tx.commit()?;
        Ok(n)
    }

    /// Records the items a receipt accepts as delivered, keeping the
    /// receipt's bytes with each entry until its `ttl` (design v1.4
    /// §10.7; the first one kept stays, unless a later one is known to come
    /// from the held item's destination). Ends origin copies, and a
    /// relay's still-queued stray copies, but only those whose `dest`
    /// issued the receipt, so a receipt forged by another node ends
    /// nothing. Returns origin copies ended.
    fn apply_accepts(tx: &Transaction<'_>, receipt: &[u8], meta: &ItemMeta) -> Result<usize> {
        let mut n = 0;
        for eid in &meta.accepts {
            tx.execute(
                "INSERT INTO delivered (eid_prefix, expires_ms, acceptance) VALUES (?1, ?2, ?3)
                 ON CONFLICT (eid_prefix)
                 DO UPDATE SET acceptance = COALESCE(delivered.acceptance, excluded.acceptance)",
                params![prefix(eid), meta.ttl_ms, receipt],
            )?;
            let held: Option<(bool, u8, Vec<u8>)> = tx
                .query_row(
                    "SELECT is_origin, state, dest FROM items WHERE eid = ?1",
                    [&eid.0[..]],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let from_dest = held.as_ref().is_some_and(|h| h.2 == meta.origin.0);
            if from_dest {
                // Known to come from the item's destination: it replaces an
                // acceptance kept earlier from anyone else.
                tx.execute(
                    "UPDATE delivered SET acceptance = ?2 WHERE eid_prefix = ?1",
                    params![prefix(eid), receipt],
                )?;
            }
            if let Some((is_origin, st, _)) = held
                && from_dest
                && (is_origin || st == state::QUEUED)
            {
                Self::delete_item(tx, eid)?;
                n += usize::from(is_origin);
            }
        }
        Ok(n)
    }

    /// The acceptance kept with a delivered-set entry, if any.
    pub fn delivered_acceptance(&self, eid: &ItemId) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT acceptance FROM delivered WHERE eid_prefix = ?1",
                [prefix(eid)],
                |r| r.get(0),
            )
            .optional()?
            .flatten())
    }

    /// Queues a kept acceptance toward its destination again (design v1.4
    /// §10.7), unless a copy is already held. `Some(true)` if queued now,
    /// `Some(false)` if already held, `None` if the queue would grow past
    /// `limit` bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn requeue_acceptance(
        &mut self,
        eid: &ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        budget: u32,
        now: u64,
        limit: u64,
    ) -> Result<Option<bool>> {
        let tx = self.tx()?;
        let held: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM items WHERE eid = ?1)",
            [&eid.0[..]],
            |r| r.get(0),
        )?;
        if held {
            return Ok(Some(false));
        }
        let queued: u64 =
            tx.query_row("SELECT COALESCE(SUM(size), 0) FROM items", [], |r| r.get(0))?;
        if queued + bytes.len() as u64 > limit {
            return Ok(None);
        }
        let new = Self::insert_item(
            &tx,
            eid,
            bytes,
            meta,
            &[],
            budget,
            state::QUEUED,
            false,
            None,
            None,
            now,
        )?;
        tx.commit()?;
        Ok(Some(new))
    }

    fn delete_item(tx: &Transaction<'_>, eid: &ItemId) -> Result<()> {
        tx.execute("DELETE FROM items WHERE eid = ?1", [&eid.0[..]])?;
        let roots: Vec<Vec<u8>> = {
            let mut stmt = tx.prepare_cached("SELECT root FROM item_chunks WHERE eid = ?1")?;
            stmt.query_map([&eid.0[..]], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        tx.execute("DELETE FROM item_chunks WHERE eid = ?1", [&eid.0[..]])?;
        for root in roots {
            Self::gc_root(tx, &root)?;
        }
        Ok(())
    }

    /// Deletes a chunked object nothing references any more.
    fn gc_root(tx: &Transaction<'_>, root: &[u8]) -> Result<()> {
        let used: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM item_chunks WHERE root = ?1)
                 OR EXISTS(SELECT 1 FROM blob_pins WHERE root = ?1)
                 OR EXISTS(SELECT 1 FROM blob_uploads WHERE root = ?1)",
            [root],
            |r| r.get(0),
        )?;
        if used {
            return Ok(());
        }
        let ids: Vec<Vec<u8>> = {
            let mut stmt =
                tx.prepare_cached("SELECT chunk_id FROM manifest_chunks WHERE root = ?1")?;
            stmt.query_map([root], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        tx.execute("DELETE FROM manifest_chunks WHERE root = ?1", [root])?;
        tx.execute("DELETE FROM manifests WHERE root = ?1", [root])?;
        tx.execute("DELETE FROM chunk_parts WHERE root = ?1", [root])?;
        Self::drop_parked(tx, root)?;
        for id in ids {
            let gone = tx.execute(
                "DELETE FROM chunks WHERE chunk_id = ?1
                 AND NOT EXISTS (SELECT 1 FROM manifest_chunks WHERE chunk_id = ?1)",
                [&id],
            )?;
            if gone > 0 {
                tx.execute("DELETE FROM chunk_owners WHERE chunk_id = ?1", [&id])?;
            }
        }
        Ok(())
    }

    // ----- custody owed to neighbours -----

    /// Owes `peer` custody for `eids`, with each item's ttl from the queue
    /// or the delivered set, so the debt outlives the copy (design §10.4).
    fn owe(tx: &Transaction<'_>, peer: NodeId, eids: &[ItemId], now: u64) -> Result<()> {
        for eid in eids {
            tx.execute(
                "INSERT OR IGNORE INTO custody_owed (peer, eid, since_ms, ttl_ms) VALUES (?1, ?2, ?3,
                    COALESCE((SELECT ttl_ms FROM items WHERE eid = ?2),
                             (SELECT expires_ms FROM delivered WHERE eid_prefix = ?4)))",
                params![&peer.0[..], &eid.0[..], now, prefix(eid)],
            )?;
        }
        Ok(())
    }

    /// Owes `peer` custody for items already held (it offered them again).
    pub fn owe_custody(&mut self, peer: NodeId, eids: &[ItemId], now: u64) -> Result<()> {
        let tx = self.tx()?;
        Self::owe(&tx, peer, eids, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Custody owed to `peer`: up to `limit` ids and the oldest owing time.
    pub fn owed_custody(&self, peer: NodeId, limit: usize) -> Result<(Vec<ItemId>, Option<u64>)> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT eid, since_ms FROM custody_owed WHERE peer = ?1 ORDER BY since_ms LIMIT ?2",
        )?;
        let rows: Vec<(ItemId, u64)> = stmt
            .query_map(params![&peer.0[..], limit as u64], |r| {
                Ok((ItemId(id32(r.get(0)?)), r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let oldest = rows.iter().map(|r| r.1).min();
        Ok((rows.into_iter().map(|r| r.0).collect(), oldest))
    }

    /// Custody for `eids` reached `peer`.
    pub fn clear_owed(&mut self, peer: NodeId, eids: &[ItemId], now: u64) -> Result<()> {
        let tx = self.tx()?;
        for eid in eids {
            tx.execute(
                "DELETE FROM custody_owed WHERE peer = ?1 AND eid = ?2",
                params![&peer.0[..], &eid.0[..]],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO custody (eid, direction, peer, at_ms) VALUES (?1, 2, ?2, ?3)",
                params![&eid.0[..], &peer.0[..], now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ----- items waiting for chunks -----

    /// Items whose chunks are to be fetched from `peer`, with their roots.
    pub fn need_chunks_from(&self, peer: NodeId) -> Result<Vec<(ItemId, Vec<Root>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT i.eid, c.root FROM items i JOIN item_chunks c ON c.eid = i.eid
             WHERE i.state = ?1 AND i.chunk_source = ?2 ORDER BY i.created_ms",
        )?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = stmt
            .query_map(params![state::NEED_CHUNKS, &peer.0[..]], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut out: Vec<(ItemId, Vec<Root>)> = Vec::new();
        for (eid, root) in rows {
            let eid = ItemId(id32(eid));
            match out.last_mut() {
                Some((e, roots)) if *e == eid => roots.push(id32(root)),
                _ => out.push((eid, vec![id32(root)])),
            }
        }
        Ok(out)
    }

    /// Items waiting for chunks from a neighbour other than `peer`, with
    /// that neighbour.
    pub fn need_chunks_elsewhere(&self, peer: NodeId) -> Result<Vec<(ItemId, Option<NodeId>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT eid, chunk_source FROM items
             WHERE state = ?1 AND (chunk_source IS NULL OR chunk_source != ?2)
             ORDER BY created_ms",
        )?;
        let rows = stmt
            .query_map(params![state::NEED_CHUNKS, &peer.0[..]], |r| {
                let src: Option<Vec<u8>> = r.get(1)?;
                Ok((ItemId(id32(r.get(0)?)), src.map(|v| PeerId(id32(v)))))
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// The neighbour a waiting item's chunks come from; `None` unless the
    /// item is waiting for chunks.
    pub fn chunk_source(&self, eid: &ItemId) -> Result<Option<NodeId>> {
        let from: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT chunk_source FROM items WHERE eid = ?1 AND state = ?2",
                params![&eid.0[..], state::NEED_CHUNKS],
                |r| r.get(0),
            )
            .optional()?;
        Ok(from.flatten().map(|v| PeerId(id32(v))))
    }

    /// All chunks of a waiting item are here: queue it and owe custody to
    /// whoever sent it. Returns that neighbour.
    pub fn chunks_arrived(&mut self, eid: &ItemId, now: u64) -> Result<Option<NodeId>> {
        let tx = self.tx()?;
        let from: Option<Option<Vec<u8>>> = tx
            .query_row(
                "SELECT chunk_source FROM items WHERE eid = ?1 AND state = ?2",
                params![&eid.0[..], state::NEED_CHUNKS],
                |r| r.get(0),
            )
            .optional()?;
        let Some(from) = from.flatten().map(|v| PeerId(id32(v))) else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE items SET state = ?2, from_peer = ?3, next_attempt_ms = 0 WHERE eid = ?1",
            params![&eid.0[..], state::QUEUED, &from.0[..]],
        )?;
        Self::owe(&tx, from, &[*eid], now)?;
        tx.commit()?;
        Ok(Some(from))
    }

    // ----- chunked objects -----

    /// Stores a whole object this node holds already (a local sender's
    /// attachment).
    pub fn put_blob(
        &mut self,
        root: &Root,
        chunk_size: u64,
        ids: &[ChunkId],
        chunks: &[Vec<u8>],
    ) -> Result<()> {
        let tx = self.tx()?;
        // The whole object replaces any partial manifest of the root, its
        // pages for another count included.
        tx.execute("DELETE FROM manifest_chunks WHERE root = ?1", [&root[..]])?;
        tx.execute("DELETE FROM chunk_parts WHERE root = ?1", [&root[..]])?;
        Self::drop_parked(&tx, &root[..])?;
        tx.execute(
            "INSERT OR REPLACE INTO manifests (root, chunk_size, total, complete) VALUES (?1, ?2, ?3, 1)",
            params![&root[..], chunk_size, ids.len() as u64],
        )?;
        for (i, (id, data)) in ids.iter().zip(chunks).enumerate() {
            tx.execute(
                "INSERT OR REPLACE INTO manifest_chunks (root, idx, chunk_id) VALUES (?1, ?2, ?3)",
                params![&root[..], i as u64, &id[..]],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO chunks (chunk_id, data) VALUES (?1, ?2)",
                params![&id[..], data],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn manifest(&self, root: &Root) -> Result<Option<ManifestInfo>> {
        let row: Option<(u64, u64, bool)> = self
            .conn
            .query_row(
                "SELECT chunk_size, total, complete FROM manifests WHERE root = ?1",
                [&root[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((chunk_size, total, complete)) = row else {
            return Ok(None);
        };
        let have: u64 = self.conn.query_row(
            "SELECT COUNT(*) FROM manifest_chunks WHERE root = ?1",
            [&root[..]],
            |r| r.get(0),
        )?;
        Ok(Some(ManifestInfo {
            chunk_size,
            total,
            have,
            complete,
        }))
    }

    /// Chunk ids of a complete manifest from `start`, at most `max`.
    pub fn manifest_ids(&self, root: &Root, start: u64, max: usize) -> Result<Vec<ChunkId>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT chunk_id FROM manifest_chunks WHERE root = ?1 AND idx >= ?2 ORDER BY idx LIMIT ?3",
        )?;
        let ids = stmt
            .query_map(params![&root[..], start, max as u64], |r| {
                Ok(id32(r.get(0)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(ids)
    }

    /// Ids held so far of the partial manifest being fetched for an item
    /// that states `count` chunks of `root`: where its next page starts.
    /// The chunk size plays no part: the ids are the root's whatever size
    /// an item states, so items that differ only in size share one fetch.
    pub fn manifest_progress(&self, root: &Root, count: u64) -> Result<u64> {
        let active: Option<(u64, bool)> = self
            .conn
            .query_row(
                "SELECT total, complete FROM manifests WHERE root = ?1",
                [&root[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((total, complete)) = active
            && total == count
        {
            return Ok(if complete {
                total
            } else {
                self.conn.query_row(
                    "SELECT COUNT(*) FROM manifest_chunks WHERE root = ?1",
                    [&root[..]],
                    |r| r.get(0),
                )?
            });
        }
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM parked_manifest_ids WHERE root = ?1 AND total = ?2",
            params![&root[..], count],
            |r| r.get(0),
        )?)
    }

    /// Adds a page of a manifest being fetched for `object`, whose count
    /// and chunk size come from the item that references it, never from
    /// the node serving the pages. Pages must arrive in order (`start` =
    /// ids held for `object`'s count, [`Self::manifest_progress`]); others
    /// are ignored. When the last page is in, the ids are checked against
    /// the root: on a mismatch that count's pages are discarded and `Err`
    /// explains.
    ///
    /// Items may misstate the count or the chunk size (by mistake, or a
    /// rogue peer's), and fetches for several items of one root can run at
    /// once, so one claim does not wipe another's pages (design §11.6
    /// item 4):
    /// - The ids do not depend on the chunk size, so a fetch whose item
    ///   states the same count shares the pages, and the manifest keeps
    ///   the largest size stated (as [`Self::widen_chunk_size`] would once
    ///   it is complete).
    /// - The first count begun keeps the partial manifest in `manifests`;
    ///   pages for other counts are kept aside (parked) until theirs is
    ///   checked. Nothing is moved while fetches interleave: a verified
    ///   parked manifest is copied in once, and a parked one is taken up
    ///   when the one in `manifests` fails its check.
    /// - At most [`MAX_PARKED_MANIFESTS`] are parked per root, so a peer
    ///   cannot grow them without limit; past that the one least recently
    ///   added to goes. A parked page is only stored at the count's own
    ///   next index, so ignored pages start nothing.
    pub fn put_manifest_page(
        &mut self,
        object: &ChunkRef,
        start: u64,
        ids: &[ChunkId],
    ) -> Result<ManifestInfo> {
        let (root, total) = (&object.root, object.count);
        let tx = self.tx()?;
        let held: Option<(u64, u64, bool)> = tx
            .query_row(
                "SELECT chunk_size, total, complete FROM manifests WHERE root = ?1",
                [&root[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let chunk_size = match held {
            Some((_, _, true)) => {
                // Verified already: the root fixed its ids, but not the
                // chunk size, which only caps the pieces held.
                drop(tx);
                self.widen_chunk_size(object)?;
                return self
                    .manifest(root)?
                    .ok_or_else(|| StoreError::new("manifest vanished"));
            }
            Some((cs, t, false)) if t == total => {
                let cs = cs.max(object.chunk_size);
                tx.execute(
                    "UPDATE manifests SET chunk_size = ?2 WHERE root = ?1",
                    params![&root[..], cs],
                )?;
                cs
            }
            Some((_, _, false)) => {
                let info = Self::put_parked_page(&tx, object, start, ids);
                // A failed check commits the discarding of its pages.
                tx.commit()?;
                return info;
            }
            None => Self::take_up_manifest(&tx, object)?,
        };
        let have: u64 = tx.query_row(
            "SELECT COUNT(*) FROM manifest_chunks WHERE root = ?1",
            [&root[..]],
            |r| r.get(0),
        )?;
        if start == have {
            for (i, id) in ids.iter().enumerate() {
                let idx = start + i as u64;
                if idx >= total {
                    break;
                }
                tx.execute(
                    "INSERT OR IGNORE INTO manifest_chunks (root, idx, chunk_id) VALUES (?1, ?2, ?3)",
                    params![&root[..], idx, &id[..]],
                )?;
            }
        }
        let have: u64 = tx.query_row(
            "SELECT COUNT(*) FROM manifest_chunks WHERE root = ?1",
            [&root[..]],
            |r| r.get(0),
        )?;
        let mut complete = false;
        if have >= total {
            let all: Vec<ChunkId> = {
                let mut stmt = tx.prepare_cached(
                    "SELECT chunk_id FROM manifest_chunks WHERE root = ?1 ORDER BY idx",
                )?;
                stmt.query_map([&root[..]], |r| Ok(id32(r.get(0)?)))?
                    .collect::<std::result::Result<_, _>>()?
            };
            if merkle_root(&all) != *root {
                // Only this count's pages go: a parked fetch for another
                // count is taken up by its next page.
                tx.execute("DELETE FROM manifest_chunks WHERE root = ?1", [&root[..]])?;
                tx.execute("DELETE FROM chunk_parts WHERE root = ?1", [&root[..]])?;
                tx.execute("DELETE FROM manifests WHERE root = ?1", [&root[..]])?;
                tx.commit()?;
                return Err(StoreError::new("manifest does not match its root"));
            }
            tx.execute(
                "UPDATE manifests SET complete = 1 WHERE root = ?1",
                [&root[..]],
            )?;
            Self::drop_parked(&tx, root)?;
            complete = true;
        }
        tx.commit()?;
        Ok(ManifestInfo {
            chunk_size,
            total,
            have,
            complete,
        })
    }

    /// Adds a page for a count other than the partial manifest's in
    /// `manifests`, to that count's parked pages. Once they are all in and
    /// match the root, they replace the partial one (whose count the root
    /// has shown to be wrong) as the verified manifest.
    fn put_parked_page(
        tx: &Transaction<'_>,
        object: &ChunkRef,
        start: u64,
        ids: &[ChunkId],
    ) -> Result<ManifestInfo> {
        let (root, total) = (&object.root, object.count);
        let parked: Option<u64> = tx
            .query_row(
                "SELECT chunk_size FROM parked_manifests WHERE root = ?1 AND total = ?2",
                params![&root[..], total],
                |r| r.get(0),
            )
            .optional()?;
        let have: u64 = tx.query_row(
            "SELECT COUNT(*) FROM parked_manifest_ids WHERE root = ?1 AND total = ?2",
            params![&root[..], total],
            |r| r.get(0),
        )?;
        let chunk_size = parked.map_or(object.chunk_size, |cs| cs.max(object.chunk_size));
        let info = |have, complete| ManifestInfo {
            chunk_size,
            total,
            have,
            complete,
        };
        if start != have || ids.is_empty() {
            return Ok(info(have, false));
        }
        let order: u64 = tx.query_row(
            "SELECT COALESCE(MAX(parked), 0) + 1 FROM parked_manifests WHERE root = ?1",
            [&root[..]],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO parked_manifests (root, total, chunk_size, parked) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (root, total) DO UPDATE SET chunk_size = ?3, parked = ?4",
            params![&root[..], total, chunk_size, order],
        )?;
        for (i, id) in ids.iter().enumerate() {
            let idx = start + i as u64;
            if idx >= total {
                break;
            }
            tx.execute(
                "INSERT OR IGNORE INTO parked_manifest_ids (root, total, idx, chunk_id)
                 VALUES (?1, ?2, ?3, ?4)",
                params![&root[..], total, idx, &id[..]],
            )?;
        }
        Self::trim_parked(tx, root)?;
        let have: u64 = tx.query_row(
            "SELECT COUNT(*) FROM parked_manifest_ids WHERE root = ?1 AND total = ?2",
            params![&root[..], total],
            |r| r.get(0),
        )?;
        if have < total {
            return Ok(info(have, false));
        }
        let all: Vec<ChunkId> = {
            let mut stmt = tx.prepare_cached(
                "SELECT chunk_id FROM parked_manifest_ids WHERE root = ?1 AND total = ?2
                 ORDER BY idx",
            )?;
            stmt.query_map(params![&root[..], total], |r| Ok(id32(r.get(0)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        if merkle_root(&all) != *root {
            Self::drop_parked_count(tx, root, total)?;
            return Err(StoreError::new("manifest does not match its root"));
        }
        tx.execute("DELETE FROM manifest_chunks WHERE root = ?1", [&root[..]])?;
        tx.execute("DELETE FROM chunk_parts WHERE root = ?1", [&root[..]])?;
        tx.execute(
            "INSERT OR REPLACE INTO manifests (root, chunk_size, total, complete)
             VALUES (?1, ?2, ?3, 1)",
            params![&root[..], chunk_size, total],
        )?;
        tx.execute(
            "INSERT INTO manifest_chunks (root, idx, chunk_id)
             SELECT root, idx, chunk_id FROM parked_manifest_ids WHERE root = ?1 AND total = ?2",
            params![&root[..], total],
        )?;
        Self::drop_parked(tx, root)?;
        Ok(info(have, true))
    }

    /// Begins the partial manifest in `manifests` for `object`'s count:
    /// with that count's parked pages if any, else empty. Returns the
    /// chunk size it keeps, the larger of the parked one's and `object`'s.
    fn take_up_manifest(tx: &Transaction<'_>, object: &ChunkRef) -> Result<u64> {
        let (root, total) = (&object.root, object.count);
        let parked: Option<u64> = tx
            .query_row(
                "SELECT chunk_size FROM parked_manifests WHERE root = ?1 AND total = ?2",
                params![&root[..], total],
                |r| r.get(0),
            )
            .optional()?;
        let chunk_size = parked.map_or(object.chunk_size, |cs| cs.max(object.chunk_size));
        tx.execute(
            "INSERT INTO manifests (root, chunk_size, total, complete) VALUES (?1, ?2, ?3, 0)",
            params![&root[..], chunk_size, total],
        )?;
        if parked.is_some() {
            tx.execute(
                "INSERT INTO manifest_chunks (root, idx, chunk_id)
                 SELECT root, idx, chunk_id FROM parked_manifest_ids
                 WHERE root = ?1 AND total = ?2",
                params![&root[..], total],
            )?;
            Self::drop_parked_count(tx, root, total)?;
        }
        Ok(chunk_size)
    }

    /// Drops the parked pages of `root` for `total` chunks.
    fn drop_parked_count(tx: &Transaction<'_>, root: &Root, total: u64) -> Result<()> {
        tx.execute(
            "DELETE FROM parked_manifest_ids WHERE root = ?1 AND total = ?2",
            params![&root[..], total],
        )?;
        tx.execute(
            "DELETE FROM parked_manifests WHERE root = ?1 AND total = ?2",
            params![&root[..], total],
        )?;
        Ok(())
    }

    /// Drops every parked manifest of `root`: once one is verified, the
    /// root has fixed the count and every other was misstated.
    fn drop_parked(tx: &Transaction<'_>, root: &[u8]) -> Result<()> {
        tx.execute("DELETE FROM parked_manifest_ids WHERE root = ?1", [root])?;
        tx.execute("DELETE FROM parked_manifests WHERE root = ?1", [root])?;
        Ok(())
    }

    /// Drops the least recently added to parked manifests of `root` past
    /// [`MAX_PARKED_MANIFESTS`].
    fn trim_parked(tx: &Transaction<'_>, root: &Root) -> Result<()> {
        let over: Vec<u64> = {
            let mut stmt = tx.prepare_cached(
                "SELECT total FROM parked_manifests WHERE root = ?1
                 ORDER BY parked DESC LIMIT -1 OFFSET ?2",
            )?;
            stmt.query_map(params![&root[..], MAX_PARKED_MANIFESTS as u64], |r| {
                r.get(0)
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        for total in over {
            Self::drop_parked_count(tx, root, total)?;
        }
        Ok(())
    }

    /// Raises a complete manifest's chunk size to `object`'s, if `object`
    /// states the manifest's own count. The root commits to the chunk ids
    /// and their count, not to the chunk size, so an earlier item could
    /// have understated it; the size only caps the pieces held of a chunk
    /// (each chunk is checked against its id), so it is never lowered, and
    /// an honest item's chunks always fit. A wrong count shows the item
    /// misstates the object: it widens nothing, so the object's size stays
    /// within what the node checked for an item with the right count
    /// (count × chunk size within `max_message_bytes`).
    pub fn widen_chunk_size(&mut self, object: &ChunkRef) -> Result<()> {
        self.conn.execute(
            "UPDATE manifests SET chunk_size = ?2
             WHERE root = ?1 AND complete = 1 AND total = ?3 AND chunk_size < ?2",
            params![&object.root[..], object.chunk_size, object.count],
        )?;
        Ok(())
    }

    /// Keeps `root` for `owner` (see the `blob_pins` table). A message
    /// names it now, so an upload of it by `owner` is no longer staged.
    pub fn pin_blob(&mut self, root: &Root, owner: &[u8]) -> Result<()> {
        let tx = self.tx()?;
        tx.execute(
            "INSERT OR IGNORE INTO blob_pins (root, owner) VALUES (?1, ?2)",
            params![&root[..], owner],
        )?;
        tx.execute(
            "DELETE FROM staged_uploads WHERE root = ?1 AND owner = ?2",
            params![&root[..], owner],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Whether `owner` pinned `root`.
    pub fn blob_pinned(&self, root: &Root, owner: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_pins WHERE root = ?1 AND owner = ?2)",
            params![&root[..], owner],
            |r| r.get(0),
        )?)
    }

    /// Records that `owner` is uploading `root`, whose chunk list is whole
    /// and checked (see the `blob_uploads` table), and stages the upload
    /// (see `staged_uploads`) at `now`, holding `reserve` bytes of
    /// `owner`'s `quota` for it until it is whole. A new upload is refused,
    /// and `false` returned, when that does not fit; one already under way
    /// or pinned for `owner` is left as it is.
    pub fn begin_upload(
        &mut self,
        root: &Root,
        owner: &[u8],
        reserve: u64,
        quota: u64,
        now: u64,
    ) -> Result<bool> {
        let tx = self.tx()?;
        let known: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_uploads WHERE root = ?1 AND owner = ?2)
                 OR EXISTS(SELECT 1 FROM blob_pins WHERE root = ?1 AND owner = ?2)",
            params![&root[..], owner],
            |r| r.get(0),
        )?;
        if known {
            return Ok(true);
        }
        if Self::staged_in(&tx, owner)?.saturating_add(reserve) > quota {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR IGNORE INTO blob_uploads (root, owner) VALUES (?1, ?2)",
            params![&root[..], owner],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO staged_uploads (root, owner, bytes, reserved, touched_ms)
             VALUES (?1, ?2, 0, ?3, ?4)",
            params![&root[..], owner, reserve.min(i64::MAX as u64), now],
        )?;
        Self::progress_in(&tx, owner, now)?;
        tx.commit()?;
        Ok(true)
    }

    /// `owner` made progress on its uploads at `now`: a chunk list or a
    /// chunk taken. The grace time of all its staged uploads starts over,
    /// so the parts of one message that take turns on a slow link keep
    /// each other, while uploads that only wait, on each other's room or
    /// for nothing, age together.
    fn progress_in(tx: &Transaction<'_>, owner: &[u8], now: u64) -> Result<()> {
        tx.execute(
            "UPDATE staged_uploads SET touched_ms = MAX(touched_ms, ?2) WHERE owner = ?1",
            params![owner, now.min(i64::MAX as u64)],
        )?;
        Ok(())
    }

    /// Bytes of `owner`'s quota that its staged uploads take (see
    /// `staged_uploads`).
    pub fn staged_bytes(&self, owner: &[u8]) -> Result<u64> {
        Ok(self.conn.query_row(STAGED_SUM, [owner], |r| r.get(0))?)
    }

    fn staged_in(tx: &Transaction<'_>, owner: &[u8]) -> Result<u64> {
        Ok(tx.query_row(STAGED_SUM, [owner], |r| r.get(0))?)
    }

    /// Whether `root` is a staged upload of `owner`'s.
    pub fn upload_staged(&self, root: &Root, owner: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM staged_uploads WHERE root = ?1 AND owner = ?2)",
            params![&root[..], owner],
            |r| r.get(0),
        )?)
    }

    /// A message of `owner`'s names `roots`: each must be pinned for
    /// `owner` (its upload whole), and none of them is staged any more,
    /// so none is collected. All or nothing, in one transaction with the
    /// check, so a collection cannot come between the two: returns `false`,
    /// and changes nothing, if a root is not pinned for `owner`.
    pub fn claim_uploads(&mut self, roots: &[Root], owner: &[u8]) -> Result<bool> {
        let tx = self.tx()?;
        for root in roots {
            let pinned: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM blob_pins WHERE root = ?1 AND owner = ?2)",
                params![&root[..], owner],
                |r| r.get(0),
            )?;
            if !pinned {
                return Ok(false);
            }
            tx.execute(
                "DELETE FROM staged_uploads WHERE root = ?1 AND owner = ?2",
                params![&root[..], owner],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Collects every staged upload untouched since before `before_ms`:
    /// its pin or unfinished upload for its mailbox ends, and the object's
    /// manifest and chunks go unless an item, another pin or another
    /// upload still references them (chunks shared by id with other
    /// objects stay too). Returns how many uploads were collected.
    pub fn collect_uploads(&mut self, before_ms: u64) -> Result<usize> {
        let tx = self.tx()?;
        let stale: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut stmt =
                tx.prepare_cached("SELECT root, owner FROM staged_uploads WHERE touched_ms < ?1")?;
            stmt.query_map([before_ms.min(i64::MAX as u64)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        for (root, owner) in &stale {
            for table in ["staged_uploads", "blob_pins", "blob_uploads"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE root = ?1 AND owner = ?2"),
                    params![root, owner],
                )?;
            }
        }
        for (root, _) in &stale {
            Self::gc_root(&tx, root)?;
        }
        tx.commit()?;
        Ok(stale.len())
    }

    /// Whether `owner` is uploading `root` and has not finished.
    pub fn uploading(&self, root: &Root, owner: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blob_uploads WHERE root = ?1 AND owner = ?2)",
            params![&root[..], owner],
            |r| r.get(0),
        )?)
    }

    /// Indexes of `root`'s chunks whose bytes `owner` sent itself, and
    /// the chunks still to come from it with the bytes held of each.
    pub fn owned_chunks(&self, root: &Root, owner: &[u8]) -> Result<OwnedChunks> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT m.idx, EXISTS(SELECT 1 FROM chunks c JOIN chunk_owners o
                     ON o.chunk_id = c.chunk_id AND o.owner = ?2
                     WHERE c.chunk_id = m.chunk_id),
                 COALESCE(length(p.data), 0)
             FROM manifest_chunks m
             LEFT JOIN chunk_parts p ON p.root = m.root AND p.idx = m.idx
             WHERE m.root = ?1 ORDER BY m.idx",
        )?;
        let rows: Vec<(u64, bool, u64)> = stmt
            .query_map(params![&root[..], owner], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let held = rows.iter().filter(|r| r.1).map(|r| r.0).collect();
        let partial = rows.iter().filter(|r| !r.1).map(|r| (r.0, r.2)).collect();
        Ok(OwnedChunks { held, partial })
    }

    /// Ends `owner`'s upload of `root` once its chunk list is whole and
    /// the owner sent every chunk's bytes: the root is pinned for it.
    /// Returns whether the root is now pinned for `owner`.
    pub fn finish_upload(&mut self, root: &Root, owner: &[u8]) -> Result<bool> {
        if self.blob_pinned(root, owner)? {
            return Ok(true);
        }
        if !self.uploading(root, owner)? {
            return Ok(false);
        }
        match self.manifest(root)? {
            Some(m) if m.complete => {}
            _ => return Ok(false),
        }
        if !self.owned_chunks(root, owner)?.partial.is_empty() {
            return Ok(false);
        }
        let tx = self.tx()?;
        tx.execute(
            "INSERT OR IGNORE INTO blob_pins (root, owner) VALUES (?1, ?2)",
            params![&root[..], owner],
        )?;
        tx.execute(
            "DELETE FROM blob_uploads WHERE root = ?1 AND owner = ?2",
            params![&root[..], owner],
        )?;
        // Whole: it takes what the object holds, no more and no less: its
        // chunks at their length, those it holds already for other objects
        // too, and its chunk list.
        tx.execute(
            "UPDATE staged_uploads SET reserved = 0, bytes =
                 (SELECT COALESCE(SUM(length(c.data)), 0) + COUNT(*) * ?3
                  FROM manifest_chunks m JOIN chunks c ON c.chunk_id = m.chunk_id
                  WHERE m.root = ?1)
             WHERE root = ?1 AND owner = ?2",
            params![&root[..], owner, LIST_ENTRY_BYTES],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// The bytes of chunk `index` of `root`, if held.
    pub fn chunk_at(&self, root: &Root, index: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT c.data FROM manifest_chunks m JOIN chunks c ON c.chunk_id = m.chunk_id
                 WHERE m.root = ?1 AND m.idx = ?2",
                params![&root[..], index],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Chunks of a complete manifest not yet held, with the bytes already
    /// fetched of each.
    pub fn missing_chunks(&self, root: &Root) -> Result<Vec<MissingChunk>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT m.idx, m.chunk_id, COALESCE(length(p.data), 0) FROM manifest_chunks m
             LEFT JOIN chunks c ON c.chunk_id = m.chunk_id
             LEFT JOIN chunk_parts p ON p.root = m.root AND p.idx = m.idx
             WHERE m.root = ?1 AND c.chunk_id IS NULL ORDER BY m.idx",
        )?;
        let rows = stmt
            .query_map([&root[..]], |r| {
                Ok(MissingChunk {
                    index: r.get(0)?,
                    id: id32(r.get(1)?),
                    have: r.get(2)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// True when the manifest is complete and every chunk is held.
    pub fn blob_complete(&self, root: &Root) -> Result<bool> {
        match self.manifest(root)? {
            Some(m) if m.complete => Ok(self.missing_chunks(root)?.is_empty()),
            _ => Ok(false),
        }
    }

    /// Appends a piece of chunk `index` at byte `offset`. A piece that does
    /// not continue exactly where the held bytes end is ignored (a
    /// duplicate or a stale resend). When `last` is set, or the chunk has
    /// reached the longest a chunk of its object may be, the chunk is
    /// checked against its id and stored; a chunk that fails is discarded
    /// so it is fetched again. A piece that would make the chunk longer
    /// than that discards what was held of it too: no source can leave a
    /// part that honest sources then fail to continue. Returns the bytes
    /// now held of the chunk (its full length once stored), or `None` if
    /// ignored.
    pub fn put_piece(
        &mut self,
        root: &Root,
        index: u64,
        offset: u64,
        data: &[u8],
        last: bool,
    ) -> Result<Option<u64>> {
        Ok(
            match self.put_piece_for(root, index, offset, data, last, None)? {
                OwnedPiece::Held(held) => held,
                OwnedPiece::OverQuota => None,
            },
        )
    }

    /// As [`Self::put_piece`], for a mailbox's upload: a chunk is taken
    /// until `owner` has sent its bytes itself, even when the node holds
    /// it already for another object, and once they check it is counted
    /// as the owner's (see the `chunk_owners` table). The bytes taken
    /// count toward `owner`'s staged uploads (see `staged_uploads`), and a
    /// piece that would take them past `quota` is refused (one within what
    /// was held for the upload never is); one taken touches the upload at
    /// `now`, which starts its grace time over.
    #[allow(clippy::too_many_arguments)]
    pub fn put_owned_piece(
        &mut self,
        root: &Root,
        index: u64,
        offset: u64,
        data: &[u8],
        last: bool,
        owner: &[u8],
        quota: u64,
        now: u64,
    ) -> Result<OwnedPiece> {
        self.put_piece_for(root, index, offset, data, last, Some((owner, quota, now)))
    }

    fn put_piece_for(
        &mut self,
        root: &Root,
        index: u64,
        offset: u64,
        data: &[u8],
        last: bool,
        upload: Option<(&[u8], u64, u64)>,
    ) -> Result<OwnedPiece> {
        let owner = upload.map(|(o, _, _)| o);
        // What `owner`'s staged upload of this root counts changes by.
        let count = |tx: &Transaction<'_>, delta: i64| -> Result<()> {
            if let Some((owner, _, _)) = upload {
                tx.execute(
                    "UPDATE staged_uploads SET bytes = MAX(bytes + ?3, 0)
                     WHERE root = ?1 AND owner = ?2",
                    params![&root[..], owner, delta],
                )?;
            }
            Ok(())
        };
        let tx = self.tx()?;
        let expected: Option<Vec<u8>> = match owner {
            None => tx
                .query_row(
                    "SELECT m.chunk_id FROM manifest_chunks m WHERE m.root = ?1 AND m.idx = ?2
                     AND NOT EXISTS (SELECT 1 FROM chunks c WHERE c.chunk_id = m.chunk_id)",
                    params![&root[..], index],
                    |r| r.get(0),
                )
                .optional()?,
            Some(owner) => tx
                .query_row(
                    "SELECT m.chunk_id FROM manifest_chunks m WHERE m.root = ?1 AND m.idx = ?2
                     AND NOT EXISTS (SELECT 1 FROM chunks c JOIN chunk_owners o
                         ON o.chunk_id = c.chunk_id AND o.owner = ?3
                         WHERE c.chunk_id = m.chunk_id)",
                    params![&root[..], index, owner],
                    |r| r.get(0),
                )
                .optional()?,
        };
        let Some(expected) = expected.map(id32) else {
            return Ok(OwnedPiece::Held(None));
        };
        let chunk_size: u64 = tx.query_row(
            "SELECT chunk_size FROM manifests WHERE root = ?1",
            [&root[..]],
            |r| r.get(0),
        )?;
        let max_len = chunk_size.saturating_add(CHUNK_TAG);
        let held: u64 = tx
            .query_row(
                "SELECT length(data) FROM chunk_parts WHERE root = ?1 AND idx = ?2",
                params![&root[..], index],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if offset != held {
            return Ok(OwnedPiece::Held(None));
        }
        if held + data.len() as u64 > max_len {
            tx.execute(
                "DELETE FROM chunk_parts WHERE root = ?1 AND idx = ?2",
                params![&root[..], index],
            )?;
            count(&tx, -(held as i64))?;
            tx.commit()?;
            return Ok(OwnedPiece::Held(None));
        }
        if let Some((owner, quota, _)) = upload {
            // What this upload takes of the quota now, and with the piece:
            // nothing more while it stays within what was held for it.
            let (bytes, reserved): (u64, u64) = tx
                .query_row(
                    "SELECT bytes, reserved FROM staged_uploads WHERE root = ?1 AND owner = ?2",
                    params![&root[..], owner],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .unwrap_or((0, 0));
            let grows = (bytes + data.len() as u64).saturating_sub(bytes.max(reserved));
            if grows > 0 && Self::staged_in(&tx, owner)?.saturating_add(grows) > quota {
                return Ok(OwnedPiece::OverQuota);
            }
        }
        count(&tx, data.len() as i64)?;
        tx.execute(
            "INSERT INTO chunk_parts (root, idx, data) VALUES (?1, ?2, ?3)
             ON CONFLICT (root, idx) DO UPDATE SET data = CAST(data || excluded.data AS BLOB)",
            params![&root[..], index, data],
        )?;
        let mut now_held = held + data.len() as u64;
        if last || now_held == max_len {
            let whole: Vec<u8> = tx.query_row(
                "SELECT data FROM chunk_parts WHERE root = ?1 AND idx = ?2",
                params![&root[..], index],
                |r| r.get(0),
            )?;
            tx.execute(
                "DELETE FROM chunk_parts WHERE root = ?1 AND idx = ?2",
                params![&root[..], index],
            )?;
            if chunk_id(&whole) == expected {
                tx.execute(
                    "INSERT OR IGNORE INTO chunks (chunk_id, data) VALUES (?1, ?2)",
                    params![&expected[..], whole],
                )?;
                if let Some((owner, _, now)) = upload {
                    tx.execute(
                        "INSERT OR IGNORE INTO chunk_owners (owner, chunk_id) VALUES (?1, ?2)",
                        params![owner, &expected[..]],
                    )?;
                    // A whole chunk that checks is progress: the mailbox's
                    // grace time starts over. Pieces that come to nothing
                    // are none.
                    Self::progress_in(&tx, owner, now)?;
                }
            } else {
                count(&tx, -(whole.len() as i64))?;
                now_held = 0;
            }
        }
        tx.commit()?;
        Ok(OwnedPiece::Held(Some(now_held)))
    }

    /// The whole object, if every chunk is held.
    pub fn read_blob(&self, root: &Root) -> Result<Option<Vec<u8>>> {
        let Some(m) = self.manifest(root)? else {
            return Ok(None);
        };
        if !m.complete {
            return Ok(None);
        }
        let mut out = Vec::new();
        for i in 0..m.total {
            match self.chunk_at(root, i)? {
                Some(c) => out.extend_from_slice(&c),
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    // ----- housekeeping -----

    /// Deletes expired items: the origin's at `ttl`, others at `ttl` +
    /// `grace_ms` (design §10.5). Returns them, with whether this node was
    /// the origin. For its own mail, the origin files the Bounce that
    /// `bounce` makes (the sender's mailbox, the Bounce's id and bytes) in
    /// the same transaction as the deletion: the sender gets exactly one,
    /// and a crash loses neither the copy nor the Bounce.
    pub fn expire(
        &mut self,
        now: u64,
        grace_ms: u64,
        bounce: &dyn Fn(&ItemId, &[u8]) -> Option<Bounce>,
    ) -> Result<Vec<(ItemId, bool)>> {
        let tx = self.tx()?;
        let rows: Vec<(Vec<u8>, bool, u8, Vec<u8>)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT eid, is_origin, kind, bytes FROM items
                 WHERE (is_origin = 1 AND ttl_ms <= ?1) OR (is_origin = 0 AND ttl_ms + ?2 <= ?1)",
            )?;
            stmt.query_map(params![now, grace_ms], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::new();
        for (eid, is_origin, kind, bytes) in rows {
            let eid = ItemId(id32(eid));
            if is_origin
                && kind == ItemKind::Mail as u8
                && let Some((mb, b_id, b)) = bounce(&eid, &bytes)
            {
                Self::file_entry(&tx, &mb, &b_id, &b, now)?;
            }
            Self::delete_item(&tx, &eid)?;
            out.push((eid, is_origin));
        }
        tx.execute(
            "DELETE FROM delivered WHERE expires_ms + ?2 <= ?1",
            params![now, grace_ms],
        )?;
        tx.execute(
            "DELETE FROM unfiled_receipts WHERE expires_ms + ?2 <= ?1",
            params![now, grace_ms],
        )?;
        // Custody owed stays until it is sent, or 30 days past the item's
        // ttl (since it was owed, if the ttl is unknown): a sender back
        // from a long outage still gets it, and does not re-send a copy.
        tx.execute(
            "DELETE FROM custody_owed WHERE COALESCE(ttl_ms, since_ms) + ?2 <= ?1",
            params![now, CUSTODY_KEEP_MS],
        )?;
        tx.commit()?;
        Ok(out)
    }

    /// Origin copies not accepted by their deadline go back to the queue
    /// with a fresh budget; the next deadline doubles (design §10.5).
    pub fn resend_overdue(&mut self, now: u64, e2e_ms: u64, budget: u32) -> Result<Vec<ItemId>> {
        let tx = self.tx()?;
        let rows: Vec<(Vec<u8>, u32)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT eid, attempts FROM items WHERE is_origin = 1 AND kind = ?1
                 AND state IN (?2, ?3) AND e2e_deadline_ms IS NOT NULL AND e2e_deadline_ms <= ?4",
            )?;
            stmt.query_map(
                params![
                    ItemKind::Mail as u8,
                    state::AWAITING_ACCEPT,
                    state::HANDED,
                    now
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::new();
        for (eid, attempts) in rows {
            let attempts = attempts.saturating_add(1);
            let next = now + e2e_ms.saturating_mul(1u64 << attempts.min(20));
            tx.execute(
                "UPDATE items SET state = ?2, handed_to = NULL, budget = ?3, attempts = ?4,
                    next_attempt_ms = 0, e2e_deadline_ms = ?5 WHERE eid = ?1",
                params![&eid, state::QUEUED, budget, attempts, next],
            )?;
            out.push(ItemId(id32(eid)));
        }
        tx.commit()?;
        Ok(out)
    }

    // ----- mailboxes -----

    /// A mailbox's entries in order.
    pub fn mailbox(&self, mailbox: &MailboxId) -> Result<Vec<FiledEntry>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, eid, filed_ms, body FROM mailbox_log WHERE mailbox = ?1 ORDER BY seq",
        )?;
        let rows = stmt
            .query_map([&mailbox[..]], |r| {
                Ok(FiledEntry {
                    seq: r.get(0)?,
                    eid: ItemId(id32(r.get(1)?)),
                    filed_ms: r.get(2)?,
                    body: r.get(3)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// Mail filed here whose acceptance is not queued yet, due for a try:
    /// noted (or last tried) at `before_ms` or earlier, or dated after
    /// `now_ms` (noted before the clock stepped back, design v1.4 row 48).
    /// Oldest first, at most `limit`.
    pub fn unsent_acceptances(
        &self,
        before_ms: u64,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<ItemId>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT eid FROM unsent_acceptances WHERE since_ms <= ?1 OR since_ms > ?2
             ORDER BY since_ms LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![before_ms, now_ms, limit], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .map(|r| r.map(|v| ItemId(id32(v))))
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// The acceptance of mail filed here is queued (or there is none).
    pub fn acceptance_queued(&mut self, eid: &ItemId) -> Result<()> {
        self.conn.execute(
            "DELETE FROM unsent_acceptances WHERE eid = ?1",
            [&eid.0[..]],
        )?;
        Ok(())
    }

    /// Receipts filed here whose content the codec has not filed yet, due
    /// for a try as in [`Self::unsent_acceptances`]: their ids and bytes.
    pub fn unfiled_receipts(
        &self,
        before_ms: u64,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<(ItemId, Vec<u8>)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT eid, bytes FROM unfiled_receipts WHERE since_ms <= ?1 OR since_ms > ?2
             ORDER BY since_ms LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![before_ms, now_ms, limit], |r| {
                Ok((ItemId(id32(r.get::<_, Vec<u8>>(0)?)), r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows)
    }

    /// What is owed for item `eid` filed here (its acceptance, or its
    /// receipt's filing) was tried at `now_ms` and is still owed: the next
    /// try waits as for a new filing.
    pub fn owed_tried(&mut self, eid: &ItemId, now_ms: u64) -> Result<()> {
        for table in ["unsent_acceptances", "unfiled_receipts"] {
            self.conn.execute(
                &format!("UPDATE {table} SET since_ms = ?2 WHERE eid = ?1"),
                params![&eid.0[..], now_ms],
            )?;
        }
        Ok(())
    }

    /// The codec has filed the content of receipt `eid` (or it has none).
    pub fn receipt_filed(&mut self, eid: &ItemId) -> Result<()> {
        self.conn
            .execute("DELETE FROM unfiled_receipts WHERE eid = ?1", [&eid.0[..]])?;
        Ok(())
    }

    /// The bytes of an item filed here.
    pub fn filed_body(&self, eid: &ItemId) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT body FROM mailbox_log WHERE eid = ?1 LIMIT 1",
                [&eid.0[..]],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// How many mailbox entries hold `eid`.
    pub fn filed_count(&self, eid: &ItemId) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM mailbox_log WHERE eid = ?1",
            [&eid.0[..]],
            |r| r.get(0),
        )?)
    }

    // ----- status -----

    pub fn item_view(&self, eid: &ItemId) -> Result<Option<ItemView>> {
        Ok(self
            .conn
            .query_row(
                "SELECT state, is_origin, handed_to, attempts FROM items WHERE eid = ?1",
                [&eid.0[..]],
                |r| {
                    Ok(ItemView {
                        state: r.get(0)?,
                        is_origin: r.get(1)?,
                        handed_to: r.get::<_, Option<Vec<u8>>>(2)?.map(|v| PeerId(id32(v))),
                        attempts: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Mail this node holds as its origin (awaiting acceptance or still
    /// queued).
    pub fn origin_mail_count(&self) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM items WHERE is_origin = 1 AND kind = ?1",
            [ItemKind::Mail as u8],
            |r| r.get(0),
        )?)
    }

    /// The receipts this node holds: those queued or in custody, and the
    /// acceptances kept with delivered-set entries (design v1.4 §10.7).
    /// Whether a node signed one or is its destination is the codec's to
    /// tell.
    pub fn held_receipts(&self) -> Result<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut q = self
            .conn
            .prepare("SELECT bytes FROM items WHERE kind = ?1")?;
        for b in q.query_map([ItemKind::Receipt as u8], |r| r.get::<_, Vec<u8>>(0))? {
            let b = b?;
            if seen.insert(b.clone()) {
                out.push(b);
            }
        }
        let mut q = self
            .conn
            .prepare("SELECT acceptance FROM delivered WHERE acceptance IS NOT NULL")?;
        for b in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let b = b?;
            if seen.insert(b.clone()) {
                out.push(b);
            }
        }
        Ok(out)
    }

    /// How many items are in each state, indexed by [`state`]; index 0
    /// counts any state not known here. What a test reads to tell a node
    /// still moving mail from an idle one.
    pub fn state_counts(&self) -> Result<[u64; 5]> {
        let mut out = [0u64; 5];
        let mut q = self
            .conn
            .prepare("SELECT state, COUNT(*) FROM items GROUP BY state")?;
        for row in q.query_map([], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, u64>(1)?)))? {
            let (st, n) = row?;
            match out.get_mut(usize::from(st)) {
                Some(slot) if st != 0 => *slot += n,
                _ => out[0] += n,
            }
        }
        Ok(out)
    }

    /// Items held and their bytes.
    pub fn queue_size(&self) -> Result<(u64, u64)> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM items",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    }

    // ----- peers -----

    pub fn peer(&self, id: NodeId) -> Result<PeerRow> {
        Ok(self
            .conn
            .query_row(
                "SELECT srtt_ms, backoff FROM peers WHERE node_id = ?1",
                [&id.0[..]],
                |r| {
                    Ok(PeerRow {
                        srtt_ms: r.get(0)?,
                        backoff: r.get(1)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    /// What the store keeps of a peer link's rate (§14.6); the default
    /// when nothing is kept. The ids of the sessions behind the held value
    /// and the floor are not kept: after a restart every session is a
    /// later one.
    pub fn peer_rate(&self, id: NodeId) -> Result<PeerRate> {
        Ok(self
            .conn
            .query_row(
                "SELECT est, est_at, est_since, held, stated, stated_at, floor_us, last_host,
                        last_probe, probe_wait_ms
                 FROM peer_rates WHERE node_id = ?1",
                [&id.0[..]],
                |r| {
                    Ok(PeerRate {
                        est: r.get(0)?,
                        est_at: r.get(1)?,
                        est_since: r.get(2)?,
                        held: r.get(3)?,
                        held_session: None,
                        stated: r.get(4)?,
                        stated_at: r.get(5)?,
                        floor_us: r.get(6)?,
                        floor_session: None,
                        last_host: r.get(7)?,
                        last_probe: r.get(8)?,
                        probe_wait_ms: r.get(9)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn save_peer_rate(&mut self, id: NodeId, rate: &PeerRate) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO peer_rates (node_id, est, est_at, est_since, held, stated,
                stated_at, floor_us, last_host, last_probe, probe_wait_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &id.0[..],
                rate.est,
                rate.est_at,
                rate.est_since,
                rate.held,
                rate.stated,
                rate.stated_at,
                rate.floor_us,
                rate.last_host,
                rate.last_probe,
                rate.probe_wait_ms
            ],
        )?;
        Ok(())
    }

    pub fn save_peer(&mut self, id: NodeId, row: PeerRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO peers (node_id, srtt_ms, backoff) VALUES (?1, ?2, ?3)
             ON CONFLICT (node_id) DO UPDATE SET srtt_ms = COALESCE(excluded.srtt_ms, srtt_ms),
                backoff = excluded.backoff",
            params![&id.0[..], row.srtt_ms, row.backoff],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunks::split_ref;
    use crate::item::{ItemCodec, TestCodec, TestItem};

    fn node(n: &str) -> NodeId {
        PeerId::for_test_name(n)
    }

    fn mail(payload: &str) -> (ItemId, Vec<u8>, ItemMeta) {
        let item = TestItem::mail(
            node("a"),
            node("c"),
            [1; 16],
            10_000,
            payload.as_bytes().to_vec(),
        );
        let bytes = item.encode();
        (TestCodec.id(&bytes), bytes, item.meta)
    }

    #[test]
    fn relay_flow_queues_hands_and_drops_on_custody() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("x");
        assert!(
            s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), false, 5)
                .unwrap()
        );
        assert!(
            !s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), false, 6)
                .unwrap()
        );
        assert_eq!(s.owed_custody(node("a"), 10).unwrap().0, vec![eid]);
        let q = s.queued(10, u64::MAX).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].path, vec![node("a")]);
        assert_eq!(s.claim(&[eid], node("b"), 11).unwrap(), vec![eid]);
        assert!(
            s.claim(&[eid], node("x"), 11).unwrap().is_empty(),
            "claimed once"
        );
        assert!(s.queued(12, u64::MAX).unwrap().is_empty());
        let out = s.custody_received(&[eid], node("b"), 13, 1000).unwrap();
        assert_eq!(out.dropped, 1);
        assert_eq!(s.lookup(&eid).unwrap(), Held::Unknown);
    }

    /// Review F5: custody owed to a sender is kept past the item's copy
    /// until 30 days after its ttl (design §10.4), not an hour, so a
    /// sender back from a long outage still gets it and sends no copy
    /// again.
    #[test]
    fn custody_owed_is_kept_until_thirty_days_past_the_ttl() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("owed");
        s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), false, 5)
            .unwrap();
        // Forwarded on: the copy goes, the debt to a stays.
        s.claim(&[eid], node("b"), 6).unwrap();
        s.custody_received(&[eid], node("b"), 7, 1000).unwrap();
        assert_eq!(s.lookup(&eid).unwrap(), Held::Unknown);
        let hour = 3_600_000;
        // a is away for two hours, then until just before ttl + 30 d.
        for now in [7 + 2 * hour, meta.ttl_ms + CUSTODY_KEEP_MS - 1] {
            s.expire(now, hour, &|_, _| None).unwrap();
            assert_eq!(
                s.owed_custody(node("a"), 10).unwrap().0,
                vec![eid],
                "at {now}"
            );
        }
        s.expire(meta.ttl_ms + CUSTODY_KEEP_MS, hour, &|_, _| None)
            .unwrap();
        assert!(s.owed_custody(node("a"), 10).unwrap().0.is_empty());
    }

    /// Review F5 (design §10.5): the origin's copy of mail that expires
    /// with no acceptance is replaced, in one transaction, by a Bounce in
    /// the sender's mailbox. Only the origin bounces, and only once.
    #[test]
    fn expired_origin_mail_bounces_to_its_sender_once() {
        let mut s = Store::open_in_memory().unwrap();
        let sender = [9; 16];
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"late".to_vec())
            .with_sender(sender);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_origin(&eid, &bytes, &item.meta, 2, Some(5_000), 1)
            .unwrap();
        // A relay's copy of other mail, expiring too: dropped silently.
        let (r_eid, r_bytes, r_meta) = mail("relayed");
        s.insert_received(
            &r_eid,
            &r_bytes,
            &r_meta,
            &[node("a")],
            2,
            node("a"),
            false,
            1,
        )
        .unwrap();
        let bounce = |id: &ItemId, b: &[u8]| {
            let m = TestCodec.parse(b).ok()?;
            TestCodec.ttl_bounce(*id, b, &m)
        };
        assert!(s.expire(9_999, 0, &bounce).unwrap().is_empty());
        assert!(s.mailbox(&sender).unwrap().is_empty());
        let gone = s.expire(10_000, 0, &bounce).unwrap();
        assert_eq!(gone, vec![(eid, true), (r_eid, false)]);
        let filed = s.mailbox(&sender).unwrap();
        assert_eq!(filed.len(), 1);
        let b = TestItem::decode(&filed[0].body).unwrap();
        assert!(b.payload.ends_with(&eid.0), "names the bounced mail");
        assert!(b.meta.accepts.is_empty(), "a bounce accepts nothing");
        s.expire(20_000, 0, &bounce).unwrap();
        assert_eq!(s.mailbox(&sender).unwrap().len(), 1);
        assert!(s.mailbox(&[1; 16]).unwrap().is_empty());
    }

    /// Review F5: a transfer to b that fails late puts back only what is
    /// still handed to b. An item requeued meanwhile and handed to c stays
    /// with c, so it is not offered a second time.
    #[test]
    fn a_late_failure_releases_only_what_is_still_handed_to_that_peer() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("claimed twice");
        s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), false, 5)
            .unwrap();
        s.claim(&[eid], node("b"), 6).unwrap();
        // No custody from b in time: back in the queue, then handed to c.
        assert_eq!(s.requeue_stale_handed(7).unwrap(), 1);
        assert_eq!(s.claim(&[eid], node("c"), 8).unwrap(), vec![eid]);
        // b's old transfer now fails.
        s.release(&[eid], node("b"), 0).unwrap();
        let v = s.item_view(&eid).unwrap().unwrap();
        assert_eq!((v.state, v.handed_to), (state::HANDED, Some(node("c"))));
        assert!(s.queued(9, u64::MAX).unwrap().is_empty());
        // c's own failure does put it back.
        s.release(&[eid], node("c"), 0).unwrap();
        assert_eq!(s.queued(9, u64::MAX).unwrap().len(), 1);
    }

    #[test]
    fn filing_a_waiting_item_leaves_the_queue_and_owes_custody_at_once() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("w");
        s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), true, 5)
            .unwrap();
        assert!(s.owed_custody(node("a"), 10).unwrap().0.is_empty());
        assert_eq!(s.chunk_source(&eid).unwrap(), Some(node("a")));
        assert!(
            s.file(&eid, &bytes, &meta, Some(node("a")), 6)
                .unwrap()
                .newly
        );
        // One step: filed, out of the queue, custody owed. No state in
        // between for a crash to strand.
        assert_eq!(s.lookup(&eid).unwrap(), Held::Filed);
        assert_eq!(s.queue_size().unwrap().0, 0);
        assert_eq!(s.chunk_source(&eid).unwrap(), None);
        assert_eq!(s.owed_custody(node("a"), 10).unwrap().0, vec![eid]);
    }

    #[test]
    fn origin_keeps_its_copy_until_accepted_and_resends_when_overdue() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("y");
        assert!(s.insert_origin(&eid, &bytes, &meta, 2, None, 0).unwrap());
        assert!(!s.insert_origin(&eid, &bytes, &meta, 2, None, 0).unwrap());
        s.claim(&[eid], node("b"), 1).unwrap();
        let out = s.custody_received(&[eid], node("b"), 2, 100).unwrap();
        assert_eq!(out.awaiting, 1);
        assert_eq!(
            s.item_view(&eid).unwrap().unwrap().state,
            state::AWAITING_ACCEPT
        );
        assert!(s.resend_overdue(50, 100, 2).unwrap().is_empty());
        assert_eq!(s.resend_overdue(102, 100, 2).unwrap(), vec![eid]);
        let v = s.item_view(&eid).unwrap().unwrap();
        assert_eq!((v.state, v.attempts), (state::QUEUED, 1));
        // Issued by another node than the mail's destination: ends nothing.
        let forged = TestCodec.accept_receipt(eid, &meta, node("x")).unwrap();
        let forged_meta = TestCodec.parse(&forged).unwrap();
        assert_eq!(s.accepted(&forged, &forged_meta).unwrap(), 0);
        assert_eq!(s.item_view(&eid).unwrap().unwrap().state, state::QUEUED);
        let r = TestCodec.accept_receipt(eid, &meta, node("c")).unwrap();
        let r_meta = TestCodec.parse(&r).unwrap();
        assert_eq!(s.accepted(&r, &r_meta).unwrap(), 1);
        assert_eq!(s.lookup(&eid).unwrap(), Held::Delivered);
    }

    /// The tester's crash-window case (review of the node links change,
    /// F1): the acceptance is applied in the filing's own transaction, so
    /// no crash can leave the receipt "delivered" (answered "have" from
    /// then on) with the origin copy still waiting for it.
    #[test]
    fn filing_an_acceptance_ends_the_origin_copy_in_the_same_transaction() {
        let (s1, s2, s3) = (node("s1"), node("s2"), node("s3"));
        let codec = TestCodec;
        let mail = TestItem::mail(s1, s3, [3; 16], 10_000_000, b"hi".to_vec()).encode();
        let m_id = codec.id(&mail);
        let m_meta = codec.parse(&mail).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let mut origin = Store::open(&path).unwrap();
        origin
            .insert_origin(&m_id, &mail, &m_meta, 2, Some(1_000), 0)
            .unwrap();
        origin.claim(&[m_id], s2, 1).unwrap();
        origin.custody_received(&[m_id], s2, 2, 1_000).unwrap();
        assert_eq!(
            origin.lookup(&m_id).unwrap(),
            Held::Item {
                state: state::AWAITING_ACCEPT,
                is_origin: true
            }
        );

        let r = codec.accept_receipt(m_id, &m_meta, s3).unwrap();
        let r_id = codec.id(&r);
        let r_meta = codec.parse(&r).unwrap();
        let filing = origin.file(&r_id, &r, &r_meta, Some(s2), 3).unwrap();
        assert_eq!(
            filing,
            Filing {
                newly: true,
                accepted: 1
            }
        );
        // The process dies right after the filing commits: nothing else
        // runs. On reopen the origin copy is gone, not stranded.
        drop(origin);
        let mut origin = Store::open(&path).unwrap();
        assert_eq!(origin.lookup(&r_id).unwrap(), Held::Delivered);
        assert_eq!(origin.lookup(&m_id).unwrap(), Held::Delivered);
        assert_eq!(origin.queue_size().unwrap(), (0, 0));
        assert!(origin.resend_overdue(5_000, 1_000, 2).unwrap().is_empty());
        assert_eq!(origin.owed_custody(s2, 10).unwrap().0, vec![r_id]);
        // A duplicate of the receipt changes nothing and ends nothing more.
        assert_eq!(
            origin.file(&r_id, &r, &r_meta, Some(s2), 4).unwrap(),
            Filing::default()
        );
    }

    /// A failed filing applies nothing: the receipt stays unknown (so a
    /// re-issue is taken again) and the origin copy keeps waiting.
    #[test]
    fn a_failed_filing_applies_no_acceptance() {
        let (s1, s2, s3) = (node("s1"), node("s2"), node("s3"));
        let codec = TestCodec;
        let mail = TestItem::mail(s1, s3, [4; 16], 10_000_000, b"yo".to_vec()).encode();
        let m_id = codec.id(&mail);
        let m_meta = codec.parse(&mail).unwrap();
        let mut origin = Store::open_in_memory().unwrap();
        origin
            .insert_origin(&m_id, &mail, &m_meta, 2, Some(1_000), 0)
            .unwrap();
        origin.claim(&[m_id], s2, 1).unwrap();
        origin.custody_received(&[m_id], s2, 2, 1_000).unwrap();
        let r = codec.accept_receipt(m_id, &m_meta, s3).unwrap();
        let r_id = codec.id(&r);
        let r_meta = codec.parse(&r).unwrap();
        // Make the last write of the filing (the custody it owes) fail.
        origin
            .conn
            .execute_batch(
                "CREATE TRIGGER fail_owe BEFORE INSERT ON custody_owed
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        assert!(origin.file(&r_id, &r, &r_meta, Some(s2), 3).is_err());
        assert_eq!(origin.lookup(&r_id).unwrap(), Held::Unknown);
        assert_eq!(
            origin.lookup(&m_id).unwrap(),
            Held::Item {
                state: state::AWAITING_ACCEPT,
                is_origin: true
            }
        );
        origin.conn.execute_batch("DROP TRIGGER fail_owe;").unwrap();
        assert_eq!(
            origin
                .file(&r_id, &r, &r_meta, Some(s2), 4)
                .unwrap()
                .accepted,
            1
        );
        assert_eq!(origin.lookup(&m_id).unwrap(), Held::Delivered);
    }

    /// Design v1.4 §10.7: the delivered set keeps the acceptance, which
    /// a relay hands back when the origin re-sends; the first acceptance
    /// kept stays unless one known to come from the destination follows.
    #[test]
    fn the_delivered_set_keeps_the_acceptance_and_requeues_it_once() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("v14");
        let forged = TestCodec.accept_receipt(eid, &meta, node("x")).unwrap();
        let forged_meta = TestCodec.parse(&forged).unwrap();
        let r = TestCodec.accept_receipt(eid, &meta, node("c")).unwrap();
        let r_meta = TestCodec.parse(&r).unwrap();
        let r_id = TestCodec.id(&r);

        // A relay that never held the mail keeps the first acceptance.
        assert_eq!(s.accepted(&forged, &forged_meta).unwrap(), 0);
        assert_eq!(s.lookup(&eid).unwrap(), Held::Delivered);
        assert_eq!(s.delivered_acceptance(&eid).unwrap(), Some(forged.clone()));
        s.accepted(&r, &r_meta).unwrap();
        assert_eq!(s.delivered_acceptance(&eid).unwrap(), Some(forged));

        // One holding a stray copy knows the destination: the real one wins.
        let mut s = Store::open_in_memory().unwrap();
        s.insert_received(&eid, &bytes, &meta, &[node("a")], 2, node("a"), false, 1)
            .unwrap();
        let forged = TestCodec.accept_receipt(eid, &meta, node("x")).unwrap();
        s.accepted(&forged, &TestCodec.parse(&forged).unwrap())
            .unwrap();
        assert!(matches!(s.lookup(&eid).unwrap(), Held::Item { .. }));
        s.accepted(&r, &r_meta).unwrap();
        assert_eq!(s.lookup(&eid).unwrap(), Held::Delivered);
        assert_eq!(s.delivered_acceptance(&eid).unwrap(), Some(r.clone()));

        // Requeued toward the origin once, however often it is asked.
        // No room: nothing queued, and the caller is told.
        assert_eq!(
            s.requeue_acceptance(&r_id, &r, &r_meta, 2, 5, r.len() as u64 - 1)
                .unwrap(),
            None
        );
        assert_eq!(
            s.requeue_acceptance(&r_id, &r, &r_meta, 2, 5, u64::MAX)
                .unwrap(),
            Some(true)
        );
        assert_eq!(
            s.requeue_acceptance(&r_id, &r, &r_meta, 2, 6, 0).unwrap(),
            Some(false)
        );
        let q = s.queued(10, u64::MAX).unwrap();
        assert_eq!(q.len(), 1);
        assert_eq!(
            (q[0].eid, q[0].kind, q[0].dest),
            (r_id, ItemKind::Receipt, node("a"))
        );
        // A receipt's own id is delivered with no acceptance kept.
        let mut s = Store::open_in_memory().unwrap();
        s.file(&r_id, &r, &r_meta, Some(node("b")), 1).unwrap();
        assert_eq!(s.lookup(&r_id).unwrap(), Held::Delivered);
        assert_eq!(s.delivered_acceptance(&r_id).unwrap(), None);
    }

    /// A store written by an older schema opens and gains the columns.
    #[test]
    fn a_version_1_store_is_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                &SCHEMA
                    .replace(
                        "    expires_ms INTEGER NOT NULL,\n    -- The acceptance (receipt) bytes that put the entry here; null for a\n    -- receipt's own id (receipts are not acknowledged).\n    acceptance BLOB\n",
                        "    expires_ms INTEGER NOT NULL\n",
                    )
                    .replace(
                        "    -- The item's ttl, when known: the debt is kept until 30 days after it.\n    ttl_ms INTEGER,\n",
                        "",
                    ),
            )
            .unwrap();
            let cols: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('delivered')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cols, 2, "the old shape");
            let cols: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_table_info('custody_owed')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(cols, 3, "the old shape");
            conn.execute_batch(
                "INSERT INTO delivered (eid_prefix, expires_ms) VALUES (x'00', 5);
                 INSERT INTO custody_owed (peer, eid, since_ms) VALUES (x'01', x'02', 3);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.delivered_acceptance(&ItemId([0; 32])).unwrap(), None);
        let owed_ttl: Option<u64> = s
            .conn
            .query_row("SELECT ttl_ms FROM custody_owed", [], |r| r.get(0))
            .unwrap();
        assert_eq!(owed_ttl, None, "an old debt keeps its row, ttl unknown");
        let v: i64 = s
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
        drop(s);
        Store::open(&path).unwrap();
    }

    #[test]
    fn filing_is_once_per_mailbox() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, mut meta) = mail("z");
        meta.mailboxes = vec![[1; 16], [2; 16]];
        assert!(
            s.file(&eid, &bytes, &meta, Some(node("b")), 1)
                .unwrap()
                .newly
        );
        assert!(
            !s.file(&eid, &bytes, &meta, Some(node("b")), 2)
                .unwrap()
                .newly
        );
        assert_eq!(s.filed_count(&eid).unwrap(), 2);
        assert_eq!(s.mailbox(&[1; 16]).unwrap()[0].seq, 1);
        assert_eq!(s.lookup(&eid).unwrap(), Held::Filed);
    }

    #[test]
    fn a_filing_notes_its_acceptance_unsent_until_it_is_queued() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, bytes, meta) = mail("unsent");
        s.file(&eid, &bytes, &meta, Some(node("b")), 100).unwrap();
        assert_eq!(s.unsent_acceptances(99, 1_000, 64).unwrap(), vec![]);
        assert_eq!(s.unsent_acceptances(100, 100, 64).unwrap(), vec![eid]);
        // A duplicate does not note it again once it is queued.
        s.acceptance_queued(&eid).unwrap();
        s.file(&eid, &bytes, &meta, Some(node("b")), 200).unwrap();
        assert_eq!(s.unsent_acceptances(1_000, 1_000, 64).unwrap(), vec![]);
        // A receipt filed here has no acceptance to send.
        let r = TestCodec.accept_receipt(eid, &meta, node("c")).unwrap();
        let r_meta = TestCodec.parse(&r).unwrap();
        s.file(&TestCodec.id(&r), &r, &r_meta, Some(node("b")), 300)
            .unwrap();
        assert_eq!(s.unsent_acceptances(1_000, 1_000, 64).unwrap(), vec![]);
    }

    /// A receipt filed here is kept with its bytes until the codec has
    /// filed it too, and dropped an hour past its ttl if it never is.
    #[test]
    fn a_receipt_is_kept_unfiled_until_the_codec_files_it() {
        let mut s = Store::open_in_memory().unwrap();
        let (eid, _, meta) = mail("receipted");
        let r = TestCodec.accept_receipt(eid, &meta, node("c")).unwrap();
        let (r_id, r_meta) = (TestCodec.id(&r), TestCodec.parse(&r).unwrap());
        s.file(&r_id, &r, &r_meta, Some(node("b")), 100).unwrap();
        assert_eq!(s.unfiled_receipts(99, 1_000, 64).unwrap(), vec![]);
        assert_eq!(
            s.unfiled_receipts(100, 100, 64).unwrap(),
            vec![(r_id, r.clone())]
        );
        // A duplicate does not note it again once it is filed.
        s.receipt_filed(&r_id).unwrap();
        s.file(&r_id, &r, &r_meta, Some(node("b")), 200).unwrap();
        assert_eq!(s.unfiled_receipts(1_000, 1_000, 64).unwrap(), vec![]);
        // One never filed goes with the delivered set's entry.
        let (eid2, _, meta2) = mail("receipted, never filed");
        let r2 = TestCodec.accept_receipt(eid2, &meta2, node("c")).unwrap();
        let r2_meta = TestCodec.parse(&r2).unwrap();
        s.file(&TestCodec.id(&r2), &r2, &r2_meta, None, 300)
            .unwrap();
        let ttl = r2_meta.ttl_ms;
        s.expire(ttl + 3_599_999, 3_600_000, &|_, _| None).unwrap();
        assert_eq!(
            s.unfiled_receipts(i64::MAX as u64, i64::MAX as u64, 64)
                .unwrap()
                .len(),
            1
        );
        s.expire(ttl + 3_600_000, 3_600_000, &|_, _| None).unwrap();
        assert_eq!(
            s.unfiled_receipts(i64::MAX as u64, i64::MAX as u64, 64)
                .unwrap(),
            vec![]
        );
    }

    /// What is owed is due ten ticks after its note or its last try, or at
    /// once when the note is dated ahead of the clock (taken before the
    /// clock stepped back); a pass takes the oldest first, up to its limit.
    #[test]
    fn owed_items_are_due_after_a_try_or_a_clock_step_back() {
        let mut s = Store::open_in_memory().unwrap();
        let (old, bytes, meta) = mail("noted first");
        s.file(&old, &bytes, &meta, None, 100).unwrap();
        let (ahead, bytes, meta) = mail("noted a day ahead");
        s.file(&ahead, &bytes, &meta, None, 86_400_000).unwrap();
        let r = TestCodec.accept_receipt(old, &meta, node("c")).unwrap();
        let (r_id, r_meta) = (TestCodec.id(&r), TestCodec.parse(&r).unwrap());
        s.file(&r_id, &r, &r_meta, None, 86_400_000).unwrap();
        // At 1000, with tries due from before 500: the first, and those
        // dated ahead.
        assert_eq!(
            s.unsent_acceptances(500, 1_000, 64).unwrap(),
            vec![old, ahead]
        );
        assert_eq!(s.unsent_acceptances(500, 1_000, 1).unwrap(), vec![old]);
        assert_eq!(s.unfiled_receipts(500, 1_000, 64).unwrap().len(), 1);
        // Tried at 1000 and still owed: not due again until 1000 is old.
        for eid in [old, ahead, r_id] {
            s.owed_tried(&eid, 1_000).unwrap();
        }
        assert_eq!(s.unsent_acceptances(999, 1_000, 64).unwrap(), vec![]);
        assert_eq!(s.unfiled_receipts(999, 1_000, 64).unwrap(), vec![]);
        assert_eq!(s.unsent_acceptances(1_000, 2_000, 64).unwrap().len(), 2);
        assert_eq!(s.unfiled_receipts(1_000, 2_000, 64).unwrap().len(), 1);
    }

    #[test]
    fn chunks_resume_at_byte_offsets_and_are_verified() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let info = s.put_manifest_page(&object, 0, &ids[..2]).unwrap();
        assert!(!info.complete);
        // An out-of-order page is ignored.
        s.put_manifest_page(&object, 0, &ids[..1]).unwrap();
        assert!(s.put_manifest_page(&object, 2, &ids[2..]).unwrap().complete);
        assert_eq!(s.missing_chunks(&root).unwrap().len(), 3);
        assert_eq!(
            s.put_piece(&root, 0, 0, &chunks[0][..1000], false).unwrap(),
            Some(1000)
        );
        assert_eq!(
            s.put_piece(&root, 0, 0, &chunks[0][..1000], false).unwrap(),
            None,
            "duplicate"
        );
        assert_eq!(s.missing_chunks(&root).unwrap()[0].have, 1000);
        assert_eq!(
            s.put_piece(&root, 0, 1000, &chunks[0][1000..], true)
                .unwrap(),
            Some(4096)
        );
        // A corrupted chunk is thrown away.
        assert_eq!(
            s.put_piece(&root, 1, 0, &[0u8; 4096], true).unwrap(),
            Some(0)
        );
        s.put_piece(&root, 1, 0, &chunks[1], true).unwrap();
        s.put_piece(&root, 2, 0, &chunks[2], true).unwrap();
        assert!(s.blob_complete(&root).unwrap());
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), data);
    }

    #[test]
    fn a_bad_manifest_is_discarded() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..9000u32).map(|i| (i % 253) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let mut wrong = ids.clone();
        wrong.swap(0, 1);
        assert!(s.put_manifest_page(&object, 0, &wrong).is_err());
        assert!(s.manifest(&object.root).unwrap().is_none());
    }

    /// Review F3: a manifest first begun with a misstated count (here by a
    /// node that served too many pages for it) no longer sticks; the next
    /// fetch, with the item's values, starts it over and completes it.
    #[test]
    fn a_manifest_begun_with_other_values_is_started_over() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 249) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let misstated = ChunkRef {
            count: 1_000,
            ..object
        };
        let junk: Vec<ChunkId> = (0..40u8).map(|i| [i; 32]).collect();
        assert!(!s.put_manifest_page(&misstated, 0, &junk).unwrap().complete);
        let info = s.put_manifest_page(&object, 0, &ids).unwrap();
        assert!(info.complete, "{info:?}");
        assert_eq!((info.total, info.have), (3, 3));
    }

    /// One step of a manifest fetch for `object`, as the node's fetch loop
    /// takes it: done if the manifest is verified, else ask the holder for
    /// the page where this count stopped and store what it serves
    /// (`served`, `per_page` ids at a time). True once verified.
    fn fetch_step(s: &mut Store, object: &ChunkRef, served: &[ChunkId], per_page: usize) -> bool {
        if s.manifest(&object.root)
            .unwrap()
            .is_some_and(|m| m.complete)
        {
            s.widen_chunk_size(object).unwrap();
            return true;
        }
        let start = s.manifest_progress(&object.root, object.count).unwrap() as usize;
        let page = &served[start.min(served.len())..(start + per_page).min(served.len())];
        s.put_manifest_page(object, start as u64, page)
            .is_ok_and(|m| m.complete)
    }

    fn parked_rows(s: &Store, root: &Root) -> (u64, u64) {
        let claims = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM parked_manifests WHERE root = ?1",
                [&root[..]],
                |r| r.get(0),
            )
            .unwrap();
        let ids = s
            .conn
            .query_row(
                "SELECT COUNT(*) FROM parked_manifest_ids WHERE root = ?1",
                [&root[..]],
                |r| r.get(0),
            )
            .unwrap();
        (claims, ids)
    }

    /// The Tester's review of #21, item 3: two fetches of one root whose
    /// items state different chunk sizes, interleaved page by page (two
    /// sessions on a slow link, a manifest of many pages). The ids do not
    /// depend on the size, so they share the pages, and both finish; each
    /// used to wipe the other's partial manifest, so neither ever did.
    #[test]
    fn interleaved_fetches_stating_other_chunk_sizes_both_finish() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 239) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        assert_eq!(object.count, 10);
        let larger = ChunkRef {
            chunk_size: 8192,
            ..object
        };
        let (mut a, mut b) = (false, false);
        for _ in 0..12 {
            b = fetch_step(&mut s, &larger, &ids, 1);
            a = fetch_step(&mut s, &object, &ids, 1);
        }
        assert!(a && b, "both fetches finish");
        // The larger size stated with the right count is kept, as once
        // the manifest is verified, so the honest item's chunks fit.
        let m = s.manifest(&root).unwrap().unwrap();
        assert_eq!((m.total, m.have, m.chunk_size), (10, 10, 8192));
        for (i, c) in chunks.iter().enumerate() {
            s.put_piece(&root, i as u64, 0, c, true).unwrap();
        }
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), data);
    }

    fn junk_ids(n: u32) -> Vec<ChunkId> {
        (0..n)
            .map(|i| {
                let mut id = [0xEE; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect()
    }

    /// The same, against an item that misstates the count, its pages
    /// served by a peer that backs it, begun first: the honest fetch keeps
    /// its own pages aside while the other runs, and finishes; the
    /// misstated pages go then.
    #[test]
    fn a_fetch_stating_another_count_does_not_starve_the_honest_one() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 233) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let larger = ChunkRef {
            chunk_size: 8192,
            ..object
        };
        let rogue = ChunkRef {
            count: 1_000,
            chunk_size: 16_384,
            ..object
        };
        let junk = junk_ids(1_000);
        let mut honest = false;
        for round in 0..12 {
            assert!(!fetch_step(&mut s, &rogue, &junk, 1));
            // Items stating either size share the honest pages.
            let item = if round % 2 == 0 { &larger } else { &object };
            honest = fetch_step(&mut s, item, &ids, 1);
            if honest {
                break;
            }
        }
        assert!(honest, "the honest fetch finishes while the other runs");
        let m = s.manifest(&root).unwrap().unwrap();
        assert_eq!((m.total, m.have, m.complete), (10, 10, true));
        assert_eq!(m.chunk_size, 8192);
        // The root fixed the count: the misstated pages are gone, and the
        // rogue item widens nothing.
        assert_eq!(parked_rows(&s, &root), (0, 0));
        assert!(fetch_step(&mut s, &rogue, &junk, 1));
        assert_eq!(s.manifest(&root).unwrap().unwrap().chunk_size, 8192);
    }

    /// Begun first, the honest fetch keeps its partial manifest however
    /// many other counts are fetched between two of its pages.
    #[test]
    fn the_first_partial_manifest_is_never_set_aside() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 231) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let junk = junk_ids(64);
        let mut done = false;
        for round in 0..10u64 {
            done = fetch_step(&mut s, &object, &ids, 1);
            for count in 0..8 {
                let rogue = ChunkRef {
                    count: 20 + round * 8 + count,
                    ..object
                };
                fetch_step(&mut s, &rogue, &junk, 4);
            }
        }
        assert!(done || fetch_step(&mut s, &object, &ids, 1));
        assert_eq!(s.manifest(&root).unwrap().unwrap().have, 10);
        assert_eq!(parked_rows(&s, &root), (0, 0));
    }

    /// A misstated count whose pages fail the root loses only its own
    /// pages: the honest fetch set aside is taken up where it was, and
    /// keeps the larger size it was begun with.
    #[test]
    fn a_failed_check_of_one_count_keeps_another_counts_pages() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 229) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let larger = ChunkRef {
            chunk_size: 8192,
            ..object
        };
        let short = ChunkRef { count: 3, ..object };
        let junk = junk_ids(3);
        assert!(s.put_manifest_page(&short, 0, &junk[..1]).is_ok());
        for _ in 0..5 {
            assert!(!fetch_step(&mut s, &larger, &ids, 1));
        }
        assert_eq!(s.manifest_progress(&root, 10).unwrap(), 5);
        assert_eq!(s.manifest_progress(&root, 3).unwrap(), 1);
        assert!(s.put_manifest_page(&short, 1, &junk[1..]).is_err());
        assert_eq!(s.manifest_progress(&root, 3).unwrap(), 0);
        assert_eq!(s.manifest_progress(&root, 10).unwrap(), 5);
        // Taken up again, it goes on where it was.
        assert!(!fetch_step(&mut s, &object, &ids, 1));
        assert_eq!(s.manifest_progress(&root, 10).unwrap(), 6);
        // A parked count whose pages fail goes alone too.
        let aside = ChunkRef {
            count: 50,
            ..object
        };
        assert!(s.put_manifest_page(&aside, 0, &junk[..1]).is_ok());
        let other = ChunkRef { count: 2, ..object };
        assert!(s.put_manifest_page(&other, 0, &junk[..2]).is_err());
        assert_eq!(s.manifest_progress(&root, 2).unwrap(), 0);
        assert_eq!(s.manifest_progress(&root, 50).unwrap(), 1);
        assert_eq!(s.manifest_progress(&root, 10).unwrap(), 6);
        let mut done = false;
        for _ in 0..4 {
            done = fetch_step(&mut s, &object, &ids, 1);
        }
        assert!(done);
        let m = s.manifest(&root).unwrap().unwrap();
        assert_eq!((m.have, m.chunk_size), (10, 8192));
    }

    /// A peer stating ever new counts for one root cannot grow what the
    /// node keeps of it: at most MAX_PARKED_MANIFESTS partial manifests
    /// are kept aside, the one least recently added to going first; a page
    /// at another index than a count's next starts nothing.
    #[test]
    fn partial_manifests_kept_per_root_are_bounded() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 227) as u8).collect();
        let (_, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let rogue_first = ChunkRef {
            count: 500,
            ..object
        };
        let junk = junk_ids(64);
        assert!(!fetch_step(&mut s, &rogue_first, &junk, 1));
        for _ in 0..4 {
            assert!(!fetch_step(&mut s, &object, &ids, 1));
        }
        for count in 20..40u64 {
            let rogue = ChunkRef { count, ..object };
            for _ in 0..3 {
                fetch_step(&mut s, &rogue, &junk, 4);
            }
            let (claims, held) = parked_rows(&s, &root);
            assert!(claims <= MAX_PARKED_MANIFESTS as u64, "{claims} parked");
            assert!(
                held <= 12 * MAX_PARKED_MANIFESTS as u64,
                "{held} ids parked"
            );
        }
        // The last counts added to are kept; the first went long ago.
        assert_eq!(s.manifest_progress(&root, 39).unwrap(), 12);
        assert_eq!(s.manifest_progress(&root, 38).unwrap(), 12);
        assert_eq!(s.manifest_progress(&root, 20).unwrap(), 0);
        assert_eq!(s.manifest_progress(&root, 10).unwrap(), 0);
        assert_eq!(s.manifest_progress(&root, 500).unwrap(), 1);
        // Pages out of order start nothing.
        let before = parked_rows(&s, &root);
        s.put_manifest_page(
            &ChunkRef {
                count: 77,
                ..object
            },
            3,
            &junk[..2],
        )
        .unwrap();
        s.put_manifest_page(
            &ChunkRef {
                count: 78,
                ..object
            },
            0,
            &[],
        )
        .unwrap();
        assert_eq!(parked_rows(&s, &root), before);
        // An honest fetch that keeps going is never the one that goes, with
        // one other count between two of its pages.
        let mut done = false;
        for count in 40..60u64 {
            let rogue = ChunkRef { count, ..object };
            fetch_step(&mut s, &rogue, &junk, 4);
            done = fetch_step(&mut s, &object, &ids, 1);
            if done {
                break;
            }
        }
        assert!(done);
        assert_eq!(parked_rows(&s, &root), (0, 0));
    }

    /// Parked pages go with the root once nothing references it, and a
    /// whole object stored here replaces every partial manifest of it.
    #[test]
    fn parked_manifests_are_collected_with_their_root() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 223) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"att".to_vec())
            .with_chunks(vec![object]);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_received(&eid, &bytes, &item.meta, &[], 2, node("a"), false, 0)
            .unwrap();
        fetch_step(&mut s, &object, &ids, 3);
        fetch_step(
            &mut s,
            &ChunkRef {
                count: 30,
                ..object
            },
            &ids,
            3,
        );
        assert_eq!(parked_rows(&s, &root), (1, 3));
        s.claim(&[eid], node("b"), 1).unwrap();
        s.custody_received(&[eid], node("b"), 2, 100).unwrap();
        assert!(s.manifest(&root).unwrap().is_none());
        assert_eq!(parked_rows(&s, &root), (0, 0));

        // A partial manifest of more ids than the object has, and one
        // parked: storing the whole object leaves neither behind.
        let long = ChunkRef {
            count: 30,
            ..object
        };
        let junk = junk_ids(12);
        fetch_step(&mut s, &long, &junk, 12);
        fetch_step(
            &mut s,
            &ChunkRef {
                count: 40,
                ..object
            },
            &junk,
            12,
        );
        assert_eq!(parked_rows(&s, &root), (1, 12));
        s.put_blob(&root, 4096, &ids, &chunks).unwrap();
        assert_eq!(parked_rows(&s, &root), (0, 0));
        assert!(s.blob_complete(&root).unwrap());
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), data);
    }

    /// The root does not commit to the chunk size: a manifest verified for
    /// an item that understated it still takes the full chunks of a later,
    /// honest item with the same root.
    #[test]
    fn an_understated_chunk_size_does_not_stick_to_a_verified_manifest() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 241) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        let understated = ChunkRef {
            chunk_size: 1024,
            ..object
        };
        assert!(s.put_manifest_page(&understated, 0, &ids).unwrap().complete);
        // Through the next page stored, as when the manifest is fetched again.
        let info = s.put_manifest_page(&object, 0, &ids).unwrap();
        assert_eq!(info.chunk_size, 4096);
        // And directly, as when the fetch finds it complete; never lowered.
        s.widen_chunk_size(&understated).unwrap();
        assert_eq!(s.manifest(&root).unwrap().unwrap().chunk_size, 4096);
        // Never by an item that misstates the count (the Tester's probe):
        // with count 1 the node's bound on count × size would allow 1 MiB.
        let miscounted = ChunkRef {
            count: 1,
            chunk_size: 1 << 20,
            ..object
        };
        s.widen_chunk_size(&miscounted).unwrap();
        s.put_manifest_page(&miscounted, 0, &ids).unwrap();
        assert_eq!(s.manifest(&root).unwrap().unwrap().chunk_size, 4096);
        for (i, c) in chunks.iter().enumerate() {
            assert_eq!(
                s.put_piece(&root, i as u64, 0, c, true).unwrap(),
                Some(c.len() as u64)
            );
        }
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), data);
    }

    /// Review F3: a chunk piece longer than the object's chunks may be is
    /// refused, and what was held of that chunk goes with it, so honest
    /// pieces from another source still complete it.
    #[test]
    fn an_over_long_piece_is_refused_and_honest_pieces_still_complete() {
        let mut s = Store::open_in_memory().unwrap();
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 247) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        let root = object.root;
        s.put_manifest_page(&object, 0, &ids).unwrap();
        // 1000 bytes, then 3200 more: past 4096 + the tag.
        assert_eq!(
            s.put_piece(&root, 0, 0, &[7; 1000], false).unwrap(),
            Some(1000)
        );
        assert_eq!(
            s.put_piece(&root, 0, 1000, &[7; 3200], false).unwrap(),
            None
        );
        assert_eq!(s.missing_chunks(&root).unwrap()[0].have, 0);
        // At once too long.
        assert_eq!(s.put_piece(&root, 1, 0, &[7; 5000], false).unwrap(), None);
        // A chunk at the longest length is checked without waiting for
        // `last`: a wrong one is dropped.
        let longest = (4096 + CHUNK_TAG) as usize;
        assert_eq!(
            s.put_piece(&root, 1, 0, &vec![7; longest], false).unwrap(),
            Some(0)
        );
        for (i, c) in chunks.iter().enumerate() {
            assert_eq!(
                s.put_piece(&root, i as u64, 0, c, true).unwrap(),
                Some(c.len() as u64)
            );
        }
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), data);
    }

    #[test]
    fn unreferenced_chunks_are_collected_with_their_item() {
        let mut s = Store::open_in_memory().unwrap();
        let (chunks, ids, object) = split_ref(&[9u8; 5000], 4096);
        let root = object.root;
        s.put_blob(&root, 4096, &ids, &chunks).unwrap();
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"att".to_vec())
            .with_chunks(vec![object]);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_received(&eid, &bytes, &item.meta, &[], 2, node("a"), false, 0)
            .unwrap();
        s.claim(&[eid], node("b"), 1).unwrap();
        s.custody_received(&[eid], node("b"), 2, 100).unwrap();
        assert!(s.manifest(&root).unwrap().is_none());
        assert!(s.read_blob(&root).unwrap().is_none());
    }

    /// A file a device uploaded and pinned stays when the item that
    /// carried it is handed on, and stays readable for its owners only.
    #[test]
    fn pinned_chunks_outlive_their_item() {
        let mut s = Store::open_in_memory().unwrap();
        let (chunks, ids, object) = split_ref(&[7u8; 5000], 4096);
        let root = object.root;
        s.put_blob(&root, 4096, &ids, &chunks).unwrap();
        s.pin_blob(&root, &[1; 16]).unwrap();
        s.pin_blob(&root, &[1; 16]).unwrap();
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"att".to_vec())
            .with_chunks(vec![object]);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_received(&eid, &bytes, &item.meta, &[], 2, node("a"), false, 0)
            .unwrap();
        s.claim(&[eid], node("b"), 1).unwrap();
        s.custody_received(&[eid], node("b"), 2, 100).unwrap();
        assert!(s.blob_complete(&root).unwrap());
        assert_eq!(s.read_blob(&root).unwrap().unwrap(), vec![7u8; 5000]);
        assert!(s.blob_pinned(&root, &[1; 16]).unwrap());
        assert!(!s.blob_pinned(&root, &[2; 16]).unwrap());
    }

    /// A device upload under way stays when an item naming its root goes,
    /// and a chunk counts for its uploader only once the uploader sent
    /// its bytes, even if another object holds that chunk already.
    #[test]
    fn an_upload_under_way_counts_only_its_own_bytes() {
        let mut s = Store::open_in_memory().unwrap();
        let owner = [1u8; 16];
        let (chunks, ids, object) = split_ref(&[7u8; 5000], 4096);
        let root = object.root;
        // Another object holds the first chunk already.
        s.put_blob(&merkle_root(&ids[..1]), 4096, &ids[..1], &chunks[..1])
            .unwrap();
        s.put_manifest_page(&object, 0, &ids).unwrap();
        assert!(s.begin_upload(&root, &owner, 0, u64::MAX, 0).unwrap());
        assert!(s.uploading(&root, &owner).unwrap());
        assert!(s.owned_chunks(&root, &owner).unwrap().held.is_empty());
        assert!(!s.finish_upload(&root, &owner).unwrap());
        // An item naming the root comes and is handed on: the upload stays.
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"att".to_vec())
            .with_chunks(vec![object]);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_received(&eid, &bytes, &item.meta, &[], 2, node("a"), false, 0)
            .unwrap();
        s.claim(&[eid], node("b"), 1).unwrap();
        s.custody_received(&[eid], node("b"), 2, 100).unwrap();
        assert!(s.manifest(&root).unwrap().is_some());
        // Its bytes, from the uploader: then the root is pinned for it.
        for (i, c) in chunks.iter().enumerate() {
            s.put_owned_piece(&root, i as u64, 0, c, true, &owner, u64::MAX, 0)
                .unwrap();
        }
        assert_eq!(s.owned_chunks(&root, &owner).unwrap().held, vec![0, 1]);
        assert!(s.finish_upload(&root, &owner).unwrap());
        assert!(s.blob_pinned(&root, &owner).unwrap());
        assert!(!s.uploading(&root, &owner).unwrap());
        assert!(s.owned_chunks(&root, &[2; 16]).unwrap().held.is_empty());
    }

    /// Uploads one object for `owner` through the store, as ChunkPut does:
    /// the checked list, then each chunk whole, then the pin.
    fn upload(s: &mut Store, owner: &[u8], data: &[u8], quota: u64, now: u64) -> Root {
        let (chunks, ids, object) = split_ref(data, 4096);
        assert!(s.begin_upload(&object.root, owner, 0, quota, now).unwrap());
        s.put_manifest_page(&object, 0, &ids).unwrap();
        for (i, c) in chunks.iter().enumerate() {
            let got = s
                .put_owned_piece(&object.root, i as u64, 0, c, true, owner, quota, now)
                .unwrap();
            assert_eq!(got, OwnedPiece::Held(Some(c.len() as u64)));
        }
        assert!(s.finish_upload(&object.root, owner).unwrap());
        object.root
    }

    /// What a mailbox's unsent uploads take is bounded: a new upload is
    /// begun only if the room it may need is left, and then never refused
    /// halfway; a piece past that room and past the quota is refused and
    /// changes nothing. A message naming an upload frees its room.
    #[test]
    fn unsent_uploads_are_bounded_per_mailbox() {
        let mut s = Store::open_in_memory().unwrap();
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let quota = 11_000;
        let first = upload(&mut s, &a, &[1u8; 6000], quota, 0);
        // Whole: its chunks and its list of two.
        assert_eq!(s.staged_bytes(&a).unwrap(), 6128);
        // A second upload of 6000 bytes that holds 4000 at its start: its
        // first chunk is within that, its second goes past the quota.
        let (chunks, ids, object) = split_ref(&[2u8; 6000], 4096);
        assert!(s.begin_upload(&object.root, &a, 4000, quota, 0).unwrap());
        assert_eq!(s.staged_bytes(&a).unwrap(), 10_128);
        s.put_manifest_page(&object, 0, &ids).unwrap();
        let put = |s: &mut Store, i: usize| {
            s.put_owned_piece(&object.root, i as u64, 0, &chunks[i], true, &a, quota, 0)
                .unwrap()
        };
        assert_eq!(put(&mut s, 0), OwnedPiece::Held(Some(4096)));
        assert_eq!(s.staged_bytes(&a).unwrap(), 10_224);
        assert_eq!(put(&mut s, 1), OwnedPiece::OverQuota);
        assert_eq!(s.staged_bytes(&a).unwrap(), 10_224, "nothing counted");
        assert_eq!(s.owned_chunks(&object.root, &a).unwrap().held, vec![0]);
        // A third upload whose room is not left is not begun.
        let third = [3u8; 32];
        assert!(!s.begin_upload(&third, &a, 777, quota, 0).unwrap());
        assert!(!s.uploading(&third, &a).unwrap());
        assert!(s.begin_upload(&third, &a, 776, quota, 0).unwrap());
        // Another mailbox has its own room.
        upload(&mut s, &b, &[4u8; 6000], quota, 0);
        // A message names the first upload: its room is free again, and
        // the second goes on.
        assert!(s.claim_uploads(&[first], &a).unwrap());
        assert_eq!(put(&mut s, 1), OwnedPiece::Held(Some(1904)));
        // A root not whole for the mailbox cannot be named.
        assert!(!s.claim_uploads(&[first, third], &a).unwrap());
        // An upload begun with room for all it sends is never refused, even
        // with the quota full: what was held for it was counted already.
        let c = [5u8; 16];
        let data: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        let (chunks, ids, object) = split_ref(&data, 4096);
        assert!(s.begin_upload(&object.root, &c, 10_000, quota, 0).unwrap());
        assert!(!s.begin_upload(&[7; 32], &c, 1001, quota, 0).unwrap());
        s.put_manifest_page(&object, 0, &ids).unwrap();
        for (i, chunk) in chunks.iter().enumerate() {
            let got = s
                .put_owned_piece(&object.root, i as u64, 0, chunk, true, &c, quota, 0)
                .unwrap();
            assert_eq!(got, OwnedPiece::Held(Some(chunk.len() as u64)));
        }
        assert!(s.finish_upload(&object.root, &c).unwrap());
        assert_eq!(
            s.staged_bytes(&c).unwrap(),
            9000 + 3 * LIST_ENTRY_BYTES,
            "whole: what it holds"
        );
        // A list of chunks the mailbox holds already costs what they hold:
        // naming one chunk twice over makes no upload free.
        let (chunks, _, _) = split_ref(&data, 4096);
        let ids = vec![chunk_id(&chunks[0]); 2];
        let twice = ChunkRef {
            root: merkle_root(&ids),
            count: 2,
            chunk_size: 4096,
        };
        let before = s.staged_bytes(&c).unwrap();
        assert!(s.begin_upload(&twice.root, &c, 0, u64::MAX, 0).unwrap());
        s.put_manifest_page(&twice, 0, &ids).unwrap();
        assert!(s.finish_upload(&twice.root, &c).unwrap());
        assert_eq!(
            s.staged_bytes(&c).unwrap(),
            before + 2 * (4096 + LIST_ENTRY_BYTES)
        );
        // A chunk that fails its id gives back what it counted.
        let before = s.staged_bytes(&b).unwrap();
        let (_, ids, object) = split_ref(&[5u8; 3000], 4096);
        assert!(s.begin_upload(&object.root, &b, 0, quota, 0).unwrap());
        s.put_manifest_page(&object, 0, &ids).unwrap();
        let wrong = vec![9u8; 3000 + CHUNK_TAG as usize];
        assert_eq!(
            s.put_owned_piece(&object.root, 0, 0, &wrong, true, &b, quota, 0)
                .unwrap(),
            OwnedPiece::Held(Some(0))
        );
        assert_eq!(s.staged_bytes(&b).unwrap(), before);
    }

    /// An upload no message names goes once it has made no progress for
    /// the grace time, its chunks with it; one that went on since, a named
    /// one, and the chunks an item still needs stay.
    #[test]
    fn unsent_uploads_are_collected_after_their_grace_time() {
        let mut s = Store::open_in_memory().unwrap();
        // Mailbox A stops at 1 000; mailbox B goes on until 5 000.
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let quota = u64::MAX;
        let idle = upload(&mut s, &a, &[1u8; 5000], quota, 1_000);
        let named = upload(&mut s, &a, &[3u8; 5000], quota, 1_000);
        let filed = upload(&mut s, &a, &[4u8; 5000], quota, 1_000);
        // Half sent: its list and one chunk.
        let (chunks, ids, half) = split_ref(&[5u8; 9000], 4096);
        assert!(s.begin_upload(&half.root, &a, 0, quota, 1_000).unwrap());
        s.put_manifest_page(&half, 0, &ids).unwrap();
        s.put_owned_piece(&half.root, 0, 0, &chunks[0], true, &a, quota, 1_000)
            .unwrap();
        // Sent, and its item still queued here: the item needs its chunks.
        let (_, _, queued_obj) = split_ref(&[6u8; 5000], 4096);
        let queued = upload(&mut s, &a, &[6u8; 5000], quota, 1_000);
        assert!(s.claim_uploads(&[queued], &a).unwrap());
        let item = TestItem::mail(node("a"), node("c"), [1; 16], 10_000, b"att".to_vec())
            .with_chunks(vec![queued_obj]);
        let bytes = item.encode();
        let eid = TestCodec.id(&bytes);
        s.insert_received(&eid, &bytes, &item.meta, &[], 2, node("a"), false, 0)
            .unwrap();
        // A message names one, a filing pins another.
        assert!(s.claim_uploads(&[named], &a).unwrap());
        s.pin_blob(&filed, &a).unwrap();
        // B: one part of a message whole at 1 000, another still going on
        // at 5 000, a chunk at a time: the whole part is kept with it.
        let done = upload(&mut s, &b, &[7u8; 5000], quota, 1_000);
        let (tchunks, tids, tobj) = split_ref(&[2u8; 5000], 4096);
        let going = tobj.root;
        assert!(s.begin_upload(&going, &b, 0, quota, 1_000).unwrap());
        s.put_manifest_page(&tobj, 0, &tids).unwrap();
        s.put_owned_piece(&going, 0, 0, &tchunks[0], true, &b, quota, 1_000)
            .unwrap();
        s.put_owned_piece(&going, 1, 0, &tchunks[1], true, &b, quota, 5_000)
            .unwrap();
        // Asking what is held, or sending pieces that come to nothing, is
        // no progress.
        assert!(s.begin_upload(&idle, &a, 0, quota, 5_000).unwrap());
        let junk = vec![0u8; 808];
        assert_eq!(
            s.put_owned_piece(&half.root, 2, 0, &junk, true, &a, quota, 5_000)
                .unwrap(),
            OwnedPiece::Held(Some(0))
        );

        assert_eq!(s.collect_uploads(1_000).unwrap(), 0, "none older yet");
        assert_eq!(s.collect_uploads(2_000).unwrap(), 2, "A's idle and half");
        for gone in [idle, half.root] {
            assert!(!s.blob_pinned(&gone, &a).unwrap());
            assert!(!s.uploading(&gone, &a).unwrap());
            assert!(s.manifest(&gone).unwrap().is_none());
            assert!(s.read_blob(&gone).unwrap().is_none());
        }
        assert!(s.chunk_at(&half.root, 0).unwrap().is_none());
        for kept in [named, filed, queued] {
            assert!(s.blob_pinned(&kept, &a).unwrap());
            assert!(s.blob_complete(&kept).unwrap());
        }
        assert_eq!(s.staged_bytes(&a).unwrap(), 0);
        assert!(s.uploading(&going, &b).unwrap());
        assert!(s.blob_pinned(&done, &b).unwrap());
        // B's go in their turn; the item's chunks never do.
        assert_eq!(s.collect_uploads(i64::MAX as u64).unwrap(), 2);
        assert!(!s.blob_pinned(&done, &b).unwrap());
        assert!(s.blob_complete(&queued).unwrap());
        assert_eq!(s.staged_bytes(&b).unwrap(), 0);
    }

    /// An upload under way in a store from before staging is staged when
    /// the store opens, so it is bounded and collected like a new one.
    #[test]
    fn uploads_under_way_are_staged_on_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.db");
        {
            let s = Store::open(&path).unwrap();
            s.conn
                .execute(
                    "INSERT INTO blob_uploads (root, owner) VALUES (?1, ?2)",
                    params![&[1u8; 32][..], &[2u8; 16][..]],
                )
                .unwrap();
            // An upload row a filing pinned over, as stores before staging
            // could hold: the mailbox received the file, so it is named.
            s.conn
                .execute_batch(
                    "INSERT INTO blob_uploads (root, owner) VALUES (zeroblob(32), zeroblob(16));
                     INSERT INTO blob_pins (root, owner) VALUES (zeroblob(32), zeroblob(16));
                     PRAGMA user_version = 4;",
                )
                .unwrap();
        }
        let mut s = Store::open(&path).unwrap();
        assert!(s.upload_staged(&[1; 32], &[2; 16]).unwrap());
        assert!(!s.upload_staged(&[0; 32], &[0; 16]).unwrap());
        assert_eq!(s.collect_uploads(u64::MAX).unwrap(), 1);
        assert!(s.blob_pinned(&[0; 32], &[0; 16]).unwrap());
    }

    #[test]
    fn survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.db");
        let (eid, bytes, meta) = mail("persist");
        {
            let mut s = Store::open(&path).unwrap();
            s.insert_origin(&eid, &bytes, &meta, 2, Some(99), 0)
                .unwrap();
            s.save_peer(
                node("b"),
                PeerRow {
                    srtt_ms: Some(640),
                    backoff: 3,
                },
            )
            .unwrap();
        }
        {
            let mut s = Store::open(&path).unwrap();
            let rate = PeerRate {
                est: Some(9.4),
                est_at: 5,
                est_since: 4,
                held: Some(11.0),
                held_session: Some(3),
                stated: Some(8),
                stated_at: 6,
                floor_us: Some(2_000_000),
                floor_session: Some(3),
                last_host: Some("192.0.2.1".into()),
                last_probe: Some(7),
                probe_wait_ms: 600_000,
            };
            s.save_peer_rate(node("b"), &rate).unwrap();
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.peer_rate(node("c")).unwrap(), PeerRate::default());
        assert_eq!(
            s.peer_rate(node("b")).unwrap(),
            PeerRate {
                est: Some(9.4),
                est_at: 5,
                est_since: 4,
                held: Some(11.0),
                held_session: None,
                stated: Some(8),
                stated_at: 6,
                floor_us: Some(2_000_000),
                floor_session: None,
                last_host: Some("192.0.2.1".into()),
                last_probe: Some(7),
                probe_wait_ms: 600_000,
            }
        );
        assert_eq!(s.queued(1, u64::MAX).unwrap().len(), 1);
        assert_eq!(s.item(&eid).unwrap().unwrap().0, bytes);
        assert_eq!(
            s.peer(node("b")).unwrap(),
            PeerRow {
                srtt_ms: Some(640),
                backoff: 3
            }
        );
    }
}
