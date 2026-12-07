//! The encrypted local database (design §18.2): one SQLCipher file holding
//! the whole mailbox, drafts, outbox, receipts, directory records, the sync
//! cursor and the device counter, with an FTS5 index for search.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::crypto::{CryptoError, DeviceCounter};
use crate::error::ClientError;
use crate::vault::DbKey;
use mm_core::MessageId;

/// The schema version this build writes.
const SCHEMA_VERSION: i64 = 4;

const SCHEMA_V1: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);

-- Every message on this device, received or sent. Received mail moves
-- new -> awaiting_release -> open, or to rejected / unavailable. Sent mail
-- is outgoing until the home node signs for every variant, then sent.
CREATE TABLE messages (
    id INTEGER PRIMARY KEY,
    msg_id BLOB,
    -- The message's uid (shared by its Bcc variants), from the opened copy.
    uid BLOB,
    folder TEXT NOT NULL CHECK (folder IN ('inbox', 'sent')),
    state TEXT NOT NULL,
    outbox_id INTEGER UNIQUE,
    filed_seq INTEGER,
    from_addr TEXT NOT NULL DEFAULT '',
    to_addrs TEXT NOT NULL DEFAULT '',
    cc_addrs TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    date_ms INTEGER NOT NULL DEFAULT 0,
    seen INTEGER NOT NULL DEFAULT 0,
    read_requested INTEGER NOT NULL DEFAULT 0,
    read_sent INTEGER NOT NULL DEFAULT 0,
    signature BLOB,
    note TEXT,
    incoming BLOB,
    opened BLOB,
    delivery_receipt BLOB
);
-- A message sent to oneself is both in sent and in inbox, under one msg_id.
CREATE UNIQUE INDEX messages_by_msg_id ON messages (msg_id, folder);
CREATE INDEX messages_by_uid ON messages (uid);
CREATE INDEX messages_by_folder ON messages (folder, date_ms);
CREATE INDEX messages_by_state ON messages (state);

-- Full-text index; rowid = messages.id.
CREATE VIRTUAL TABLE messages_fts USING fts5 (
    subject, body, people,
    tokenize = 'unicode61 remove_diacritics 2'
);

CREATE TABLE drafts (
    id INTEGER PRIMARY KEY,
    to_line TEXT NOT NULL,
    cc_line TEXT NOT NULL,
    bcc_line TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    in_reply_to BLOB,
    read_receipt INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

-- One row per message the user sent. state: awaiting_keys, sealed,
-- submitted, failed.
CREATE TABLE outbox (
    id INTEGER PRIMARY KEY,
    created_ms INTEGER NOT NULL,
    state TEXT NOT NULL,
    composed BLOB NOT NULL,
    missing TEXT NOT NULL DEFAULT '',
    error TEXT
);

-- One row per sealed variant. The submission bytes and msg_id are fixed
-- here before the first attempt and never change, so a retry resends the
-- same content id and the node files it once. state: sealed, submitted,
-- failed.
CREATE TABLE submissions (
    msg_id BLOB PRIMARY KEY,
    outbox_id INTEGER NOT NULL REFERENCES outbox (id),
    recipients BLOB NOT NULL,
    submission BLOB NOT NULL,
    blobs BLOB NOT NULL,
    state TEXT NOT NULL,
    receipt BLOB,
    attempts INTEGER NOT NULL DEFAULT 0,
    -- Per-variant retry wait after a refusal that may pass (§8.7).
    failures INTEGER NOT NULL DEFAULT 0,
    next_ms INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
CREATE INDEX submissions_by_outbox ON submissions (outbox_id);

-- Verified statements about the user's sent mail, one per statement oid.
CREATE TABLE receipts (
    oid BLOB PRIMARY KEY,
    msg_id BLOB NOT NULL,
    kind TEXT NOT NULL,
    code INTEGER,
    mailbox BLOB,
    device BLOB,
    at_ms INTEGER NOT NULL,
    statement BLOB NOT NULL,
    -- The node's Stamp, kept as evidence with the statement (§11.5).
    stamp BLOB
);
CREATE INDEX receipts_by_msg ON receipts (msg_id);

-- Receipts this device signed and must still hand to its node
-- (SendReceipt, op 26).
CREATE TABLE send_queue (
    id INTEGER PRIMARY KEY,
    msg_id BLOB NOT NULL,
    receipt BLOB NOT NULL,
    created_ms INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);

-- Recipients' directory objects from Lookup, for sealing offline.
CREATE TABLE directory (
    address TEXT PRIMARY KEY,
    mailbox BLOB NOT NULL,
    material BLOB NOT NULL,
    fetched_ms INTEGER NOT NULL
);

-- Log entries this version does not process (or could not verify yet),
-- kept so a later version can. A resync starts a new log epoch, whose
-- sequence numbers start again.
CREATE TABLE raw_entries (
    log_epoch BLOB NOT NULL,
    seq INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    body BLOB NOT NULL,
    note TEXT,
    PRIMARY KEY (log_epoch, seq)
);
";

/// Version 2: the device's own renewed certificates (design §11.4, "Which
/// certificate a release uses"), and when each received message's first
/// Release went out.
const SCHEMA_V2: &str = "
-- Certificates this device made by renewing, with the KEM private key of
-- each. accepted_ms: when the home node's PublishKeys (op 28) first
-- answered success (0, or 12 for a repeat); until then the certificate is
-- published again at each session start and every 10 minutes.
CREATE TABLE own_certs (
    oid BLOB PRIMARY KEY,
    cert BLOB NOT NULL,
    secret BLOB NOT NULL,
    hlc INTEGER NOT NULL,
    not_before INTEGER NOT NULL,
    not_after INTEGER NOT NULL,
    created_ms INTEGER NOT NULL,
    accepted_ms INTEGER,
    last_publish_ms INTEGER,
    last_status INTEGER
);
ALTER TABLE messages ADD COLUMN first_release_ms INTEGER;
";

/// Version 3: each recipient's home node beside its mailbox. Mailbox ids
/// are unique only per node, so a receipt counts for the recipient with
/// both (design v1.4 row 34 (a)). Rows stored before hold none, and are
/// matched by mailbox alone, as they were.
const SCHEMA_V3: &str = "
-- CBOR [(address, home node id)], one per recipient of the variant.
ALTER TABLE submissions ADD COLUMN homes BLOB;
-- The home node of the recipient mailbox a receipt is about.
ALTER TABLE receipts ADD COLUMN home BLOB;
";

/// Version 4: attachments (design §11.6).
const SCHEMA_V4: &str = "
-- A draft's files, as CBOR.
ALTER TABLE drafts ADD COLUMN attachments BLOB;

-- The files of a message, and the long body of received mail sent as
-- message/x-mm1-body. For sent mail `data` is the file as attached. For
-- received mail `reference` is what the crypto layer needs to decrypt it
-- (it holds the file's key), and `data` stays null until every chunk is
-- fetched and the file opens; a long body's text goes to messages.body.
CREATE TABLE attachments (
    message_id INTEGER NOT NULL REFERENCES messages (id) ON DELETE CASCADE,
    idx INTEGER NOT NULL,
    name TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL,
    long_body INTEGER NOT NULL DEFAULT 0,
    reference BLOB,
    root BLOB,
    count INTEGER NOT NULL DEFAULT 0,
    chunk_size INTEGER NOT NULL DEFAULT 0,
    -- The chunk ids, once fetched and checked against the root.
    manifest BLOB,
    data BLOB,
    -- Why it is not here yet (a fetch that may pass), or, with failed,
    -- why it never will be.
    note TEXT,
    failed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (message_id, idx)
);
CREATE INDEX attachments_by_root ON attachments (root);

-- Chunks of received attachments as they arrive, resumed at byte offsets
-- after a cut (§11.6 item 5). A chunk is complete once its id checks.
CREATE TABLE blob_chunks (
    root BLOB NOT NULL,
    idx INTEGER NOT NULL,
    data BLOB NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (root, idx)
);
";

/// The local database.
#[derive(Debug)]
pub(crate) struct Store {
    pub(crate) conn: Connection,
}

pub(crate) fn to_cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("CBOR encoding into memory cannot fail");
    out
}

pub(crate) fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ClientError> {
    ciborium::from_reader(bytes).map_err(|e| ClientError::Store(format!("bad stored record: {e}")))
}

pub(crate) fn id_blob(id: &MessageId) -> Vec<u8> {
    id.0.to_vec()
}

pub(crate) fn blob_id(bytes: &[u8]) -> Result<MessageId, ClientError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ClientError::Store("bad stored message id".into()))?;
    Ok(MessageId(arr))
}

impl Store {
    /// Opens (or creates) the database at `path` with `key`. A wrong key is
    /// reported as an error, never as an empty mailbox.
    pub(crate) fn open(path: &Path, key: &DbKey) -> Result<Self, ClientError> {
        let conn = Connection::open(path)?;
        Self::init(conn, key)
    }

    /// An encrypted in-memory database (tests).
    #[cfg(test)]
    pub(crate) fn open_in_memory(key: &DbKey) -> Result<Self, ClientError> {
        Self::init(Connection::open_in_memory()?, key)
    }

    fn init(conn: Connection, key: &DbKey) -> Result<Self, ClientError> {
        sqlcipher_ready()?;
        // The key must be the first statement on the connection.
        conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key.to_hex()))?;
        // The app and its sync pass use two connections: a writer waits for
        // the other's transaction rather than failing.
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        // Touching the schema checks the key: SQLCipher fails here with
        // "file is not a database" if it is wrong.
        let check: Result<i64, _> =
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0));
        if let Err(e) = check {
            return Err(ClientError::Store(format!(
                "cannot open the mailbox database (wrong key or damaged file): {e}"
            )));
        }
        let cipher: Option<String> = conn
            .query_row("PRAGMA cipher_version", [], |r| r.get(0))
            .optional()?;
        if cipher.is_none() {
            return Err(ClientError::Store(
                "SQLite was built without SQLCipher".into(),
            ));
        }
        // Outbox state, receipts and the device counter must survive a crash
        // or power cut once a call returns.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;",
        )?;
        let mut store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<(), ClientError> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0..=3 => {
                let tx = self.conn.transaction()?;
                if version == 0 {
                    tx.execute_batch(SCHEMA_V1)?;
                }
                if version <= 1 {
                    tx.execute_batch(SCHEMA_V2)?;
                }
                if version <= 2 {
                    tx.execute_batch(SCHEMA_V3)?;
                }
                tx.execute_batch(SCHEMA_V4)?;
                tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
                tx.commit()?;
                Ok(())
            }
            SCHEMA_VERSION => Ok(()),
            newer => Err(ClientError::Store(format!(
                "the mailbox database was written by a newer version (schema {newer})"
            ))),
        }
    }

    pub(crate) fn meta_get<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, ClientError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        bytes.map(|b| from_cbor(&b)).transpose()
    }

    pub(crate) fn meta_set<T: Serialize>(
        conn: &Connection,
        key: &str,
        value: &T,
    ) -> Result<(), ClientError> {
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, to_cbor(value)],
        )?;
        Ok(())
    }

    pub(crate) fn meta_delete(conn: &Connection, key: &str) -> Result<(), ClientError> {
        conn.execute("DELETE FROM meta WHERE key = ?1", [key])?;
        Ok(())
    }

    /// The device statement counter (§18.2).
    pub(crate) fn counter(&self) -> StoreCounter<'_> {
        StoreCounter { conn: &self.conn }
    }
}

/// How long [`sqlcipher_ready`] waits for another thread's start-up of
/// SQLCipher before it gives up.
const SQLCIPHER_START_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Waits until SQLCipher can take a key in this process.
///
/// SQLite marks itself initialised before it runs SQLCipher's own start-up
/// (`sqlcipher_extra_init`: its heap, crypto provider and random state), and
/// it runs that outside its init lock. So when two threads open their first
/// connections at once, one can return from SQLite's start-up and send
/// `PRAGMA key` while the other is still starting SQLCipher. SQLCipher then
/// refuses the key ("An error occurred with PRAGMA key or rekey"), and the
/// app would report a good key as wrong. A failed key also leaves that
/// connection read-only, so a retry has to use a new connection.
///
/// The first caller probes with a throwaway in-memory connection until a key
/// takes; every other caller waits here for that result. The probe retries,
/// rather than trusting its own open, because SQLite may have been started
/// first by a connection opened elsewhere in the process.
fn sqlcipher_ready() -> Result<(), ClientError> {
    static READY: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    READY
        .get_or_init(|| {
            let started = std::time::Instant::now();
            loop {
                let probe = Connection::open_in_memory()
                    .and_then(|c| c.execute_batch("PRAGMA key = 'start-up probe';"));
                match probe {
                    Ok(()) => return Ok(()),
                    Err(e) if started.elapsed() >= SQLCIPHER_START_LIMIT => {
                        return Err(format!("SQLCipher did not start: {e}"));
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
                }
            }
        })
        .clone()
        .map_err(ClientError::Store)
}

/// Hands out `dseq` values, each committed before it is returned.
#[derive(Debug)]
pub(crate) struct StoreCounter<'a> {
    conn: &'a Connection,
}

impl DeviceCounter for StoreCounter<'_> {
    fn next_dseq(&mut self) -> Result<u64, CryptoError> {
        if !self.conn.is_autocommit() {
            // Inside a transaction the number would only be durable at
            // commit, and a rollback could hand it out twice.
            return Err(CryptoError(
                "device counter used inside a transaction".into(),
            ));
        }
        let fail =
            |e: rusqlite::Error| CryptoError(format!("cannot store the device counter: {e}"));
        // An explicit transaction, so a failed commit is reported rather
        // than lost when the statement is dropped: the number is only
        // handed out once it is on disk.
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(fail)?;
        let value = self.conn.query_row(
            "INSERT INTO counters (name, value) VALUES ('dseq', 1)
             ON CONFLICT (name) DO UPDATE SET value = value + 1
             RETURNING value",
            [],
            |r| r.get::<_, i64>(0),
        );
        let value = match value {
            Ok(v) => v,
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Err(fail(e));
            }
        };
        if let Err(e) = self.conn.execute_batch("COMMIT") {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Err(fail(e));
        }
        u64::try_from(value).map_err(|_| CryptoError("device counter out of range".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{SeededRng, unique};

    fn temp_db() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mm-store-{}-{}.db", std::process::id(), unique()))
    }

    #[test]
    fn counter_never_repeats_across_reopen() {
        let path = temp_db();
        let key = DbKey::generate(&mut SeededRng::new(1));
        let first = {
            let store = Store::open(&path, &key).unwrap();
            let mut c = store.counter();
            (c.next_dseq().unwrap(), c.next_dseq().unwrap())
        };
        assert_eq!(first, (1, 2));
        let store = Store::open(&path, &key).unwrap();
        assert_eq!(store.counter().next_dseq().unwrap(), 3);
        drop(store);
        remove_db(&path);
    }

    #[test]
    fn counter_refuses_inside_a_transaction() {
        let key = DbKey::generate(&mut SeededRng::new(1));
        let store = Store::open_in_memory(&key).unwrap();
        store.conn.execute_batch("BEGIN").unwrap();
        assert!(store.counter().next_dseq().is_err());
        store.conn.execute_batch("ROLLBACK").unwrap();
        assert_eq!(store.counter().next_dseq().unwrap(), 1);
    }

    #[test]
    fn the_file_is_encrypted_and_a_wrong_key_is_refused() {
        let path = temp_db();
        let key = DbKey::generate(&mut SeededRng::new(5));
        {
            let store = Store::open(&path, &key).unwrap();
            Store::meta_set(&store.conn, "probe", &"a very recognisable secret phrase").unwrap();
            store
                .conn
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        let needle = b"recognisable";
        assert!(!raw.windows(needle.len()).any(|w| w == needle));
        assert!(!raw.starts_with(b"SQLite format 3"));

        let wrong = DbKey::generate(&mut SeededRng::new(6));
        let err = Store::open(&path, &wrong).unwrap_err();
        assert!(err.to_string().contains("wrong key"), "{err}");

        let store = Store::open(&path, &key).unwrap();
        let back: Option<String> = store.meta_get("probe").unwrap();
        assert_eq!(back.as_deref(), Some("a very recognisable secret phrase"));
        drop(store);
        remove_db(&path);
    }

    /// Stores opened at once on many threads all take their keys.
    /// SQLCipher starts up once per process, so the start-up race is only
    /// live when this happens to be the first test of a run to open a
    /// store; `tests/first_open.rs` runs the same check as the first opens
    /// of a fresh process every time.
    #[test]
    fn stores_opened_at_once_on_many_threads_all_take_their_keys() {
        let threads = 8;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let key = DbKey::generate(&mut SeededRng::new(100 + t as u64));
                    barrier.wait();
                    let store = Store::open_in_memory(&key).map_err(|e| e.to_string())?;
                    Store::meta_set(&store.conn, "probe", &t).map_err(|e| e.to_string())
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    }

    #[test]
    fn an_older_database_gains_files_and_keeps_its_drafts() {
        for from in [1, 2, 3] {
            let path = temp_db();
            let key = DbKey::generate(&mut SeededRng::new(2));
            {
                let conn = Connection::open(&path).unwrap();
                conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key.to_hex()))
                    .unwrap();
                conn.execute_batch(SCHEMA_V1).unwrap();
                if from >= 2 {
                    conn.execute_batch(SCHEMA_V2).unwrap();
                }
                if from == 3 {
                    conn.execute_batch(SCHEMA_V3).unwrap();
                }
                conn.execute_batch(&format!("PRAGMA user_version = {from};"))
                    .unwrap();
                conn.execute(
                    "INSERT INTO drafts (to_line, cc_line, bcc_line, subject, body, read_receipt,
                                         updated_ms)
                     VALUES ('bob@south', '', '', 'kept', 'body', 0, 1)",
                    [],
                )
                .unwrap();
            }
            let store = Store::open(&path, &key).unwrap();
            let version: i64 = store
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, SCHEMA_VERSION, "from {from}");
            let (subject, files): (String, Option<Vec<u8>>) = store
                .conn
                .query_row("SELECT subject, attachments FROM drafts", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            assert_eq!((subject.as_str(), files), ("kept", None), "from {from}");
            for table in ["attachments", "blob_chunks", "own_certs"] {
                let n: i64 = store
                    .conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                    .unwrap();
                assert_eq!(n, 0, "from {from}");
            }
            drop(store);
            // Opening again changes nothing.
            drop(Store::open(&path, &key).unwrap());
            remove_db(&path);
        }
    }

    /// A database of schema 2 opens, and gains each recipient's home node
    /// beside its mailbox (design v1.4 row 34 (a)); its rows stay.
    #[test]
    fn a_schema_2_database_gains_the_home_columns() {
        let path = temp_db();
        let key = DbKey::generate(&mut SeededRng::new(7));
        {
            let store = Store::open(&path, &key).unwrap();
            store
                .conn
                .execute_batch(
                    "ALTER TABLE submissions DROP COLUMN homes;
                     ALTER TABLE receipts DROP COLUMN home;
                     DROP TABLE blob_chunks;
                     DROP TABLE attachments;
                     ALTER TABLE drafts DROP COLUMN attachments;
                     INSERT INTO receipts (oid, msg_id, kind, at_ms, statement)
                         VALUES (x'01', x'02', 'accept', 0, x'');
                     PRAGMA user_version = 2;",
                )
                .unwrap();
        }
        let store = Store::open(&path, &key).unwrap();
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let (n, home): (i64, Option<Vec<u8>>) = store
            .conn
            .query_row("SELECT count(*), max(home) FROM receipts", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((n, home), (1, None));
        store
            .conn
            .query_row("SELECT count(homes) FROM submissions", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap();
        drop(store);
        remove_db(&path);
    }

    pub(crate) fn remove_db(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Bytes as one CBOR byte string, not an array of numbers.
pub(crate) mod serde_bytes {
    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(b)
    }

    pub(crate) struct BytesVisitor;

    impl<'de> Visitor<'de> for BytesVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bytes")
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut out = Vec::new();
            while let Some(b) = seq.next_element::<u8>()? {
                out.push(b);
            }
            Ok(out)
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        d.deserialize_byte_buf(BytesVisitor)
    }
}

/// A list of byte strings, each as one CBOR byte string.
pub(crate) mod serde_bytes_list {
    use serde::de::{SeqAccess, Visitor};
    use serde::ser::SerializeSeq;
    use serde::{Deserializer, Serializer};

    struct Item<'a>(&'a [u8]);

    impl serde::Serialize for Item<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_bytes(self.0)
        }
    }

    struct Owned(Vec<u8>);

    impl<'de> serde::Deserialize<'de> for Owned {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_byte_buf(super::serde_bytes::BytesVisitor)
                .map(Owned)
        }
    }

    pub(crate) fn serialize<S: Serializer>(list: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(list.len()))?;
        for b in list {
            seq.serialize_element(&Item(b))?;
        }
        seq.end()
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        struct ListVisitor;

        impl<'de> Visitor<'de> for ListVisitor {
            type Value = Vec<Vec<u8>>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of byte strings")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(Owned(b)) = seq.next_element::<Owned>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        d.deserialize_seq(ListVisitor)
    }
}

/// Serde for [`MessageId`] (which `mm-core` defines without serde).
pub(crate) mod serde_msg_id {
    use mm_core::MessageId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(id: &MessageId, s: S) -> Result<S::Ok, S::Error> {
        id.0.serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<MessageId, D::Error> {
        <[u8; 32]>::deserialize(d).map(MessageId)
    }
}
