//! The mail service's own tables, beside the node's `node.db`: accounts'
//! certificates, enrolled devices, the directory records learned from other
//! nodes, mailbox logs (design §12.1), the origin's submissions, and the
//! destination's escrow rows and releases (§11.4).
//!
//! Every write that the design puts in one transaction is one SQLite
//! transaction here (`synchronous = FULL`, as the node's store).

use std::path::Path;

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, NodeId, Oid};
use rusqlite::{Connection, OptionalExtension, Params, Row, Statement, Transaction, params};

use crate::proto::DirRecord;

pub type Result<T> = std::result::Result<T, rusqlite::Error>;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS user_certs(mailbox BLOB PRIMARY KEY, cert BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS devices(kid BLOB PRIMARY KEY, mailbox BLOB NOT NULL,
    cert BLOB NOT NULL, kem BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS bundles(mailbox BLOB PRIMARY KEY, epoch INTEGER NOT NULL,
    bundle BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS versions(mailbox BLOB PRIMARY KEY, version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS remote(address TEXT PRIMARY KEY, version INTEGER NOT NULL,
    material BLOB NOT NULL, seal BLOB, home BLOB);
CREATE TABLE IF NOT EXISTS logs(mailbox BLOB NOT NULL, seq INTEGER NOT NULL,
    kind INTEGER NOT NULL, filed_hlc INTEGER NOT NULL, body BLOB NOT NULL,
    dedup BLOB NOT NULL, PRIMARY KEY(mailbox, seq), UNIQUE(mailbox, dedup));
CREATE TABLE IF NOT EXISTS log_heads(mailbox BLOB PRIMARY KEY, epoch BLOB NOT NULL,
    next_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS submissions(submit_oid BLOB PRIMARY KEY, msg_id BLOB NOT NULL,
    receipt BLOB NOT NULL, envelopes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS origin_msgs(msg_id BLOB PRIMARY KEY, mailbox BLOB NOT NULL,
    device BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS filed_envelopes(eid BLOB PRIMARY KEY, receipt BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS ttl_bounces(eid BLOB PRIMARY KEY, bounce BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS escrow(msg_id BLOB NOT NULL, mailbox BLOB NOT NULL,
    eid BLOB NOT NULL, accept_oid BLOB NOT NULL, wrap_hash BLOB NOT NULL, k2 BLOB NOT NULL,
    k3 BLOB, origin BLOB NOT NULL, PRIMARY KEY(msg_id, mailbox));
CREATE TABLE IF NOT EXISTS releases(msg_id BLOB NOT NULL, mailbox BLOB NOT NULL,
    device BLOB NOT NULL, which INTEGER NOT NULL, grant_bytes BLOB NOT NULL,
    delivery BLOB, PRIMARY KEY(msg_id, mailbox, device, which));
CREATE TABLE IF NOT EXISTS release_sends(msg_id BLOB NOT NULL, mailbox BLOB NOT NULL,
    device BLOB NOT NULL, which INTEGER NOT NULL,
    PRIMARY KEY(msg_id, mailbox, device, which));
CREATE TABLE IF NOT EXISTS stamps(digest BLOB PRIMARY KEY, stamp BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS filings(n INTEGER PRIMARY KEY AUTOINCREMENT, msg_id BLOB NOT NULL,
    mailbox BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS device_certs(oid BLOB PRIMARY KEY, kid BLOB NOT NULL,
    mailbox BLOB NOT NULL, cert BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS device_certs_by_kid ON device_certs(kid);
";

/// A fixed-size value from a stored blob; a blob of another length is a
/// corrupt row, and an error rather than a zeroed value.
fn arr<const N: usize>(v: Vec<u8>) -> Result<[u8; N]> {
    let len = v.len();
    v.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("a stored value of {len} bytes where {N} belong").into(),
        )
    })
}

/// A directory record stored from another node. `sealed` holds its seal
/// and home node; `None` for one stored before versions were sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRow {
    pub version: u64,
    pub material: Vec<u8>,
    pub sealed: Option<([u8; 64], NodeId)>,
}

/// A stored record's seal and home node, if both are there and whole. A
/// row stored before versions were sealed has neither; one with a part
/// missing or of another length counts as unsealed too, so a sealed record
/// replaces it, rather than failing every read of its address.
fn sealed_parts(seal: Option<Vec<u8>>, home: Option<Vec<u8>>) -> Option<([u8; 64], NodeId)> {
    Some((seal?.try_into().ok()?, Kid(home?.try_into().ok()?)))
}

/// What [`MailStore::put_remote`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutRemote {
    Stored,
    /// The same home node's record at this version or a higher one is
    /// stored.
    NotNewer,
    /// A record that another home node sealed is stored: its material.
    OtherHome(Vec<u8>),
}

/// A log entry as stored: (seq, kind, filed hlc, body).
pub type RawEntry = (u64, u8, u64, Vec<u8>);

/// A stored submission: its receipt and its Envelopes.
pub type StoredSubmission = (Vec<u8>, Vec<Vec<u8>>);

/// A stored release: its grant, and the receipt that its ReleaseReceipt
/// answers: the DeliveryReceipt for K2, the status-2 ReadReceipt for K3.
/// `delivery` is `None` only in K2 rows stored before the store kept it; a
/// K3 row stored before it kept the ReadReceipt holds the DeliveryReceipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRelease {
    pub grant: Vec<u8>,
    pub delivery: Option<Vec<u8>>,
}

/// A release whose receipts have not yet reached the origin's queue:
/// `(msg_id, mailbox, device, which)`.
pub type ReleaseKey = (MessageId, MailboxId, Kid, u8);

/// One escrow row (design §11.4 step 3).
#[derive(Clone, Debug)]
pub struct EscrowRow {
    pub eid: Oid,
    pub accept_oid: Oid,
    pub wrap_hash: [u8; 32],
    pub k2: zeroize::Zeroizing<[u8; 32]>,
    pub k3: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub origin: NodeId,
}

/// A device enrolled here.
#[derive(Clone, Debug)]
pub struct DeviceRow {
    pub mailbox: MailboxId,
    pub cert: Vec<u8>,
    pub kem: [u8; 32],
}

/// A log entry to append.
#[derive(Clone, Debug)]
pub struct NewEntry {
    pub mailbox: MailboxId,
    pub kind: u8,
    pub body: Vec<u8>,
    /// Entries with the same dedup key in one mailbox are filed once,
    /// whatever their kinds: keys of different kinds must never be equal.
    pub dedup: Vec<u8>,
}

#[derive(Debug)]
pub struct MailStore {
    conn: Conn,
}

/// The store's connection. Each use first ends a transaction left open
/// (one dropped, after a failed commit or an early return, whose rollback
/// on drop failed too), and fails if it cannot: a write would join it, reported saved though it is never
/// committed, and a read would see its writes, which never will be. A
/// version read there could go out, and the same version go out again
/// with other content once the transaction is gone, which peers, taking a
/// record only at a higher version, would never take (design §9).
///
/// So nothing is reported saved, or read, inside such a transaction: no
/// version read there goes out, and none needs raising above it. Its own
/// writes were reported failed; rolled back, none of them is lost.
#[derive(Debug)]
struct Conn(Connection);

impl Conn {
    /// The connection, with no transaction left open on it.
    fn ready(&self) -> Result<&Connection> {
        if !self.0.is_autocommit() {
            if let Err(e) = rollback(&self.0) {
                tracing::warn!("cannot roll back a transaction left open: {e}");
                return Err(e);
            }
            tracing::warn!("rolled back a transaction left open");
        }
        Ok(&self.0)
    }

    fn ready_mut(&mut self) -> Result<&mut Connection> {
        self.ready()?;
        Ok(&mut self.0)
    }

    fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize> {
        self.ready()?.execute(sql, params)
    }

    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> Result<T>,
    {
        self.ready()?.query_row(sql, params, f)
    }

    fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        self.ready()?.prepare(sql)
    }

    fn transaction(&mut self) -> Result<Transaction<'_>> {
        self.ready_mut()?.transaction()
    }

    fn transaction_with_behavior(
        &mut self,
        behavior: rusqlite::TransactionBehavior,
    ) -> Result<Transaction<'_>> {
        self.ready_mut()?.transaction_with_behavior(behavior)
    }
}

impl MailStore {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Schema and migration in one transaction (as mm-node's store does):
        // a crash leaves the old schema or the new one.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let had_release_sends: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table'
             AND name = 'release_sends')",
            [],
            |r| r.get(0),
        )?;
        tx.execute_batch(SCHEMA)?;
        let has_delivery: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('releases') WHERE name = 'delivery')",
            [],
            |r| r.get(0),
        )?;
        if !has_delivery {
            tx.execute_batch("ALTER TABLE releases ADD COLUMN delivery BLOB")?;
        }
        let has_seal: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('remote') WHERE name = 'seal')",
            [],
            |r| r.get(0),
        )?;
        if !has_seal {
            // Records stored before versions were sealed keep serving
            // devices, but none goes to a peer, and any sealed record of
            // the same address replaces it (design v1.4 row 49).
            tx.execute_batch(
                "ALTER TABLE remote ADD COLUMN seal BLOB;
                 ALTER TABLE remote ADD COLUMN home BLOB;",
            )?;
        }
        if !had_release_sends {
            // A store from before held sends were kept: its releases' sends
            // may have failed, unseen. Each is sent once more; the origin
            // files each receipt once.
            tx.execute_batch(
                "INSERT OR IGNORE INTO release_sends(msg_id, mailbox, device, which)
                 SELECT msg_id, mailbox, device, which FROM releases",
            )?;
        }
        tx.commit()?;
        Ok(Self { conn: Conn(conn) })
    }

    pub fn tx(&mut self) -> Result<Transaction<'_>> {
        self.conn.transaction()
    }

    // ----- meta -----

    pub fn meta(&self, k: &str) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row("SELECT v FROM meta WHERE k = ?1", [k], |r| r.get(0))
            .optional()
    }

    pub fn set_meta(&self, k: &str, v: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO meta(k, v) VALUES (?1, ?2)",
            params![k, v],
        )?;
        Ok(())
    }

    /// Saves this node's newly signed NodeKeys under `key` and raises the
    /// version of each of `bump`'s directory records, in one transaction.
    /// Apart, a crash or a failure between the two would leave the new keys
    /// kept and the versions not raised, for good: the next start reuses
    /// the kept keys and raises nothing, so the records would have changed
    /// at the same version, and peers, which take a record only at a
    /// higher version, would never take them (design §9). Each version
    /// goes above the floor given with it too: one a record may have gone
    /// out at, though the store no longer holds it.
    pub fn save_node_keys(
        &mut self,
        key: &str,
        keys: &[u8],
        bump: &[(MailboxId, u64)],
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO meta(k, v) VALUES (?1, ?2)",
            params![key, keys],
        )?;
        #[cfg(test)]
        super::tests::between_key_save_and_bump()?;
        #[cfg(test)]
        let bump = if super::tests::skip_key_bump() {
            &bump[..bump.len().min(1)]
        } else {
            bump
        };
        for (mailbox, floor) in bump {
            raise_version(&tx, mailbox, *floor)?;
        }
        #[cfg(test)]
        if super::tests::leave_key_tx_open() {
            // A failed commit whose rollback on drop failed too.
            std::mem::forget(tx);
            return Err(rusqlite::Error::InvalidParameterName(
                "injected failed commit, its transaction left open".into(),
            ));
        }
        tx.commit()?;
        #[cfg(test)]
        super::tests::after_key_commit()?;
        Ok(())
    }

    /// What the store holds of this node's NodeKeys under `key`, after a
    /// save of new ones reported a failure, or while that is in doubt: the
    /// kept keys, if no transaction is open and they may go out at the kept
    /// versions; `None` if not, or if a read fails.
    ///
    /// They may if no version is below `sent`'s, the highest each record
    /// may have gone out at, and they are `old`, the keys records went out
    /// with, or every version is above `sent`'s: other keys at a version
    /// already sent would never reach a peer that took the first copy,
    /// which takes a record only at a higher version. A transaction left
    /// open (one whose rollback on drop failed) is rolled back
    /// first, as at every use of the store ([`Conn`]); `None` while it
    /// cannot be. A version lower than one that went out (a store put back
    /// from a copy, say) holds the keys back until a save raises it above.
    pub fn kept_node_keys(
        &self,
        key: &str,
        old: &[u8],
        sent: &[(MailboxId, u64)],
    ) -> Option<Vec<u8>> {
        #[cfg(test)]
        if super::tests::fail_key_reread() {
            return None;
        }
        let saved = self.meta(key).ok()??;
        let mut raised = true;
        for (mailbox, v) in sent {
            let now = self.version(mailbox).ok()?;
            if now < *v {
                return None;
            }
            raised &= now > *v;
        }
        (saved == old || raised).then_some(saved)
    }

    // ----- directory -----

    pub fn user_cert(&self, mailbox: &MailboxId) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT cert FROM user_certs WHERE mailbox = ?1",
                [&mailbox.0[..]],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn set_user_cert(&self, mailbox: &MailboxId, cert: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO user_certs(mailbox, cert) VALUES (?1, ?2)",
            params![&mailbox.0[..], cert],
        )?;
        Ok(())
    }

    pub fn device(&self, kid: &Kid) -> Result<Option<DeviceRow>> {
        self.conn
            .query_row(
                "SELECT mailbox, cert, kem FROM devices WHERE kid = ?1",
                [&kid.0[..]],
                |r| {
                    Ok(DeviceRow {
                        mailbox: MailboxId(arr(r.get(0)?)?),
                        cert: r.get(1)?,
                        kem: arr(r.get(2)?)?,
                    })
                },
            )
            .optional()
    }

    pub fn device_kids(&self) -> Result<Vec<Kid>> {
        let mut st = self.conn.prepare("SELECT kid FROM devices")?;
        let rows = st.query_map([], |r| Ok(Kid(arr(r.get(0)?)?)))?;
        rows.collect()
    }

    pub fn devices_of(&self, mailbox: &MailboxId) -> Result<Vec<Vec<u8>>> {
        let mut st = self
            .conn
            .prepare("SELECT cert FROM devices WHERE mailbox = ?1 ORDER BY kid")?;
        let rows = st.query_map([&mailbox.0[..]], |r| r.get(0))?;
        rows.collect()
    }

    /// Every DeviceCert held for a device (design v1.4 row 30: a device may
    /// hold several), as stored, in no particular order.
    pub fn device_certs(&self, kid: &Kid) -> Result<Vec<Vec<u8>>> {
        device_certs(self.conn.ready()?, kid)
    }

    /// Stores one of a device's DeviceCerts; true if it was new.
    pub fn put_device_cert(
        &self,
        oid: &Oid,
        kid: &Kid,
        mailbox: &MailboxId,
        cert: &[u8],
    ) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO device_certs(oid, kid, mailbox, cert) VALUES (?1, ?2, ?3, ?4)",
            params![&oid.0[..], &kid.0[..], &mailbox.0[..], cert],
        )?;
        Ok(n == 1)
    }

    /// Stores a device; true if it was new or changed.
    pub fn put_device(&self, kid: &Kid, row: &DeviceRow) -> Result<bool> {
        if let Some(old) = self.device(kid)?
            && old.cert == row.cert
        {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO devices(kid, mailbox, cert, kem) VALUES (?1, ?2, ?3, ?4)",
            params![&kid.0[..], &row.mailbox.0[..], row.cert, &row.kem[..]],
        )?;
        Ok(true)
    }

    pub fn bundle(&self, mailbox: &MailboxId) -> Result<Option<(u64, Vec<u8>)>> {
        self.conn
            .query_row(
                "SELECT epoch, bundle FROM bundles WHERE mailbox = ?1",
                [&mailbox.0[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    /// Stores a KeyBundle if it is newer (or the first); true if stored.
    pub fn put_bundle(&self, mailbox: &MailboxId, epoch: u64, bundle: &[u8]) -> Result<bool> {
        if let Some((old, bytes)) = self.bundle(mailbox)?
            && (old > epoch || (old == epoch && bytes == bundle))
        {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO bundles(mailbox, epoch, bundle) VALUES (?1, ?2, ?3)",
            params![&mailbox.0[..], epoch, bundle],
        )?;
        Ok(true)
    }

    pub fn version(&self, mailbox: &MailboxId) -> Result<u64> {
        Ok(self
            .conn
            .query_row(
                "SELECT version FROM versions WHERE mailbox = ?1",
                [&mailbox.0[..]],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    pub fn bump_version(&self, mailbox: &MailboxId) -> Result<u64> {
        bump_version(self.conn.ready()?, mailbox)
    }

    /// The record stored for `address`: its version and material, and
    /// its seal and home node unless it was stored before versions were
    /// sealed.
    pub fn remote(&self, address: &str) -> Result<Option<RemoteRow>> {
        self.conn
            .query_row(
                "SELECT version, material, seal, home FROM remote WHERE address = ?1",
                [address],
                |r| {
                    Ok(RemoteRow {
                        version: r.get(0)?,
                        material: r.get(1)?,
                        sealed: sealed_parts(r.get(2)?, r.get(3)?),
                    })
                },
            )
            .optional()
    }

    /// Stores a record that home node `home` sealed, learned from another
    /// node, if it is new for its address: none is stored, the stored one
    /// was stored before versions were sealed, or it is the same home
    /// node's at a lower version. A stored record of another home node
    /// stays: versions of two nodes do not compare, and the caller decides
    /// with [`MailStore::replace_remote`].
    pub fn put_remote(&self, address: &str, home: &NodeId, rec: &DirRecord) -> Result<PutRemote> {
        match self.remote(address)? {
            Some(RemoteRow {
                sealed: Some((_, stored_home)),
                material,
                ..
            }) if stored_home != *home => return Ok(PutRemote::OtherHome(material)),
            Some(RemoteRow {
                sealed: Some(_),
                version,
                ..
            }) if version >= rec.version => return Ok(PutRemote::NotNewer),
            _ => {}
        }
        self.write_remote(address, home, rec)?;
        Ok(PutRemote::Stored)
    }

    /// Replaces the record stored for `address` with `rec`, if the stored
    /// one is still `old` (its material); true if stored. If another write
    /// came first, `rec` is put as [`MailStore::put_remote`] puts it: a
    /// concurrent record of the same home, say, is then ordered by version,
    /// so the newer of the two stays whichever was written first.
    pub fn replace_remote(
        &self,
        address: &str,
        home: &NodeId,
        rec: &DirRecord,
        old: &[u8],
    ) -> Result<bool> {
        match self.remote(address)? {
            Some(row) if row.material == old => {
                self.write_remote(address, home, rec)?;
                Ok(true)
            }
            _ => Ok(self.put_remote(address, home, rec)? == PutRemote::Stored),
        }
    }

    fn write_remote(&self, address: &str, home: &NodeId, rec: &DirRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO remote(address, version, material, seal, home)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                address,
                rec.version,
                rec.material,
                &rec.seal[..],
                &home.0[..]
            ],
        )?;
        Ok(())
    }

    /// Every record stored from other nodes, sealed or not:
    /// (address, version, material).
    pub fn remotes(&self) -> Result<Vec<(String, u64, Vec<u8>)>> {
        let mut st = self
            .conn
            .prepare("SELECT address, version, material FROM remote ORDER BY address")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        rows.collect()
    }

    /// The records stored from other nodes with their seals, as they go to
    /// a peer; those stored before versions were sealed are left out, and
    /// so is a row whose seal or home is not whole (one no write of this
    /// store makes): it counts as unsealed, as in [`MailStore::remote`].
    pub fn sealed_remotes(&self) -> Result<Vec<DirRecord>> {
        let mut st = self
            .conn
            .prepare("SELECT version, material, seal, home FROM remote ORDER BY address")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, u64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                sealed_parts(r.get(2)?, r.get(3)?),
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            if let (version, material, Some((seal, _))) = row? {
                out.push(DirRecord {
                    version,
                    material,
                    seal,
                });
            }
        }
        Ok(out)
    }

    // ----- mailbox logs -----

    /// The log's epoch, made on first use.
    pub fn log_epoch(&self, mailbox: &MailboxId, fresh: [u8; 8]) -> Result<[u8; 8]> {
        if let Some(e) = self
            .conn
            .query_row(
                "SELECT epoch FROM log_heads WHERE mailbox = ?1",
                [&mailbox.0[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            return arr(e);
        }
        self.conn.execute(
            "INSERT INTO log_heads(mailbox, epoch, next_seq) VALUES (?1, ?2, 1)",
            params![&mailbox.0[..], &fresh[..]],
        )?;
        Ok(fresh)
    }

    /// Entries after `after`, at most `max_items` and about `max_bytes`.
    /// Returns the entries and whether more wait.
    pub fn entries(
        &self,
        mailbox: &MailboxId,
        after: u64,
        max_items: u32,
        max_bytes: u32,
    ) -> Result<(Vec<RawEntry>, bool)> {
        let mut st = self.conn.prepare(
            "SELECT seq, kind, filed_hlc, body FROM logs WHERE mailbox = ?1 AND seq > ?2
             ORDER BY seq LIMIT ?3",
        )?;
        let limit = i64::from(max_items.max(1)) + 1;
        let rows = st.query_map(params![&mailbox.0[..], after, limit], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        let mut out: Vec<(u64, u8, u64, Vec<u8>)> = Vec::new();
        let mut bytes = 0usize;
        let mut more = false;
        for row in rows {
            let row: (u64, u8, u64, Vec<u8>) = row?;
            if out.len() >= max_items.max(1) as usize
                || (!out.is_empty() && bytes + row.3.len() > max_bytes as usize)
            {
                more = true;
                break;
            }
            bytes += row.3.len();
            out.push(row);
        }
        Ok((out, more))
    }

    // ----- origin -----

    /// The Envelopes of every stored submission.
    pub fn submission_envelopes(&self) -> Result<Vec<Vec<u8>>> {
        let mut q = self.conn.prepare("SELECT envelopes FROM submissions")?;
        let mut out = Vec::new();
        for b in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            out.extend(split_blobs(&b?));
        }
        Ok(out)
    }

    pub fn submission(&self, submit: &Oid) -> Result<Option<StoredSubmission>> {
        submission(self.conn.ready()?, submit)
    }

    /// SQLite's integrity check, as mm-node's store runs it.
    pub fn integrity_check(&self) -> std::result::Result<(), String> {
        let conn = self.conn.ready().map_err(|e| e.to_string())?;
        mm_node::store::integrity_check(conn).map_err(|e| e.to_string())
    }

    pub fn origin_of(&self, msg_id: &MessageId) -> Result<Option<(MailboxId, Kid)>> {
        origin_of(self.conn.ready()?, msg_id)
    }

    /// The TTL Bounce this node signed for its own Envelope `eid`, kept
    /// first so the sender gets that one Bounce however often it is asked.
    /// Returns the Bounce kept (an earlier one wins).
    pub fn keep_ttl_bounce(&mut self, eid: &Oid, bounce: &[u8]) -> Result<Vec<u8>> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ttl_bounces(eid, bounce) VALUES (?1, ?2)",
            params![&eid.0[..], bounce],
        )?;
        self.conn.query_row(
            "SELECT bounce FROM ttl_bounces WHERE eid = ?1",
            [&eid.0[..]],
            |r| r.get(0),
        )
    }

    pub fn ttl_bounce(&self, eid: &Oid) -> Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT bounce FROM ttl_bounces WHERE eid = ?1",
                [&eid.0[..]],
                |r| r.get(0),
            )
            .optional()
    }

    pub fn filed_envelope(&self, eid: &Oid) -> Result<Option<Vec<u8>>> {
        filed_envelope(self.conn.ready()?, eid)
    }

    // ----- destination -----

    pub fn escrow(&self, msg_id: &MessageId, mailbox: &MailboxId) -> Result<Option<EscrowRow>> {
        self.conn
            .query_row(
                "SELECT eid, accept_oid, wrap_hash, k2, k3, origin FROM escrow
                 WHERE msg_id = ?1 AND mailbox = ?2",
                params![&msg_id.0[..], &mailbox.0[..]],
                |r| {
                    Ok(EscrowRow {
                        eid: Oid(arr(r.get(0)?)?),
                        accept_oid: Oid(arr(r.get(1)?)?),
                        wrap_hash: arr(r.get(2)?)?,
                        k2: zeroize::Zeroizing::new(arr(r.get(3)?)?),
                        k3: r
                            .get::<_, Option<Vec<u8>>>(4)?
                            .map(arr)
                            .transpose()?
                            .map(zeroize::Zeroizing::new),
                        origin: Kid(arr(r.get(5)?)?),
                    })
                },
            )
            .optional()
    }

    pub fn release(
        &self,
        msg_id: &MessageId,
        mailbox: &MailboxId,
        device: &Kid,
        which: u8,
    ) -> Result<Option<StoredRelease>> {
        release(self.conn.ready()?, msg_id, mailbox, device, which)
    }

    pub fn stamp(&self, digest: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        stamp(self.conn.ready()?, digest)
    }

    /// The releases whose receipts still wait to be sent, oldest first,
    /// each with its origin (`None` once its escrow row is gone).
    pub fn release_sends(&self) -> Result<Vec<(ReleaseKey, Option<NodeId>)>> {
        let mut st = self.conn.prepare(
            "SELECT s.msg_id, s.mailbox, s.device, s.which, e.origin FROM release_sends s
             LEFT JOIN escrow e ON e.msg_id = s.msg_id AND e.mailbox = s.mailbox
             ORDER BY s.rowid",
        )?;
        let rows = st.query_map([], |r| {
            let origin: Option<Vec<u8>> = r.get(4)?;
            Ok((
                (
                    MessageId(arr(r.get(0)?)?),
                    MailboxId(arr(r.get(1)?)?),
                    Kid(arr(r.get(2)?)?),
                    r.get(3)?,
                ),
                origin.map(arr).transpose()?.map(Kid),
            ))
        })?;
        rows.collect()
    }

    /// Marks a release's receipts as waiting to be sent (again).
    pub fn hold_release_send(&self, key: &ReleaseKey) -> Result<()> {
        put_release_send(self.conn.ready()?, key)
    }

    /// A release's receipts are queued for the origin: nothing waits.
    pub fn release_sent(&self, key: &ReleaseKey) -> Result<()> {
        let (m, mailbox, device, which) = key;
        self.conn.execute(
            "DELETE FROM release_sends WHERE msg_id = ?1 AND mailbox = ?2 AND device = ?3
             AND which = ?4",
            params![&m.0[..], &mailbox.0[..], &device.0[..], which],
        )?;
        Ok(())
    }

    /// Names another origin for an escrow row (a test's stand-in for mail
    /// from a node whose release key this node does not hold).
    #[cfg(test)]
    pub fn set_escrow_origin(&self, m: &MessageId, mailbox: &MailboxId, origin: &NodeId) {
        self.conn
            .execute(
                "UPDATE escrow SET origin = ?3 WHERE msg_id = ?1 AND mailbox = ?2",
                params![&m.0[..], &mailbox.0[..], &origin.0[..]],
            )
            .unwrap();
    }

    /// Replaces a release's stored grant (a test's stand-in for a row that
    /// no longer reads).
    #[cfg(test)]
    pub fn set_release_grant(&self, key: &ReleaseKey, grant: &[u8]) {
        let (m, mailbox, device, which) = key;
        self.conn
            .execute(
                "UPDATE releases SET grant_bytes = ?5 WHERE msg_id = ?1 AND mailbox = ?2
                 AND device = ?3 AND which = ?4",
                params![&m.0[..], &mailbox.0[..], &device.0[..], which, grant],
            )
            .unwrap();
    }

    /// Drops a release's DeliveryReceipt, as rows stored before the store
    /// kept it have none.
    #[cfg(test)]
    pub fn forget_release_delivery(&self, key: &ReleaseKey) {
        let (m, mailbox, device, which) = key;
        self.conn
            .execute(
                "UPDATE releases SET delivery = NULL WHERE msg_id = ?1 AND mailbox = ?2
                 AND device = ?3 AND which = ?4",
                params![&m.0[..], &mailbox.0[..], &device.0[..], which],
            )
            .unwrap();
    }

    /// Keeps `delivery` with a release stored before the store kept the
    /// DeliveryReceipt, once a repeat has shown it is the one answered.
    pub fn fill_release_delivery(&self, key: &ReleaseKey, delivery: &[u8]) -> Result<()> {
        let (m, mailbox, device, which) = key;
        self.conn.execute(
            "UPDATE releases SET delivery = ?5 WHERE msg_id = ?1 AND mailbox = ?2
             AND device = ?3 AND which = ?4 AND delivery IS NULL",
            params![&m.0[..], &mailbox.0[..], &device.0[..], which, delivery],
        )?;
        Ok(())
    }

    /// Keeps `answer` as the receipt a release answers, in place of the
    /// one its row keeps (a K3 row from before holds the DeliveryReceipt).
    pub fn put_release_answer(&self, key: &ReleaseKey, answer: &[u8]) -> Result<()> {
        let (m, mailbox, device, which) = key;
        self.conn.execute(
            "UPDATE releases SET delivery = ?5 WHERE msg_id = ?1 AND mailbox = ?2
             AND device = ?3 AND which = ?4",
            params![&m.0[..], &mailbox.0[..], &device.0[..], which, answer],
        )?;
        Ok(())
    }

    /// Every filing, in order: `(msg_id, mailbox)`.
    pub fn filings(&self) -> Result<Vec<(MessageId, MailboxId)>> {
        let mut st = self
            .conn
            .prepare("SELECT msg_id, mailbox FROM filings ORDER BY n")?;
        let rows = st.query_map([], |r| {
            Ok((MessageId(arr(r.get(0)?)?), MailboxId(arr(r.get(1)?)?)))
        })?;
        rows.collect()
    }
}

/// Ends a transaction left open on `conn`, dropping its writes.
fn rollback(conn: &Connection) -> Result<()> {
    #[cfg(test)]
    super::tests::fail_rollback()?;
    conn.execute_batch("ROLLBACK")
}

/// Raises a mailbox's directory record version by one (from 0 if it has
/// none); the new version. Runs alone or inside a transaction.
fn bump_version(conn: &Connection, mailbox: &MailboxId) -> Result<u64> {
    raise_version(conn, mailbox, 0)
}

/// [`bump_version`], to above `floor` at least.
fn raise_version(conn: &Connection, mailbox: &MailboxId, floor: u64) -> Result<u64> {
    // `execute`, not a `RETURNING` row: outside a transaction it reports a
    // failed commit, which a dropped row reader would not.
    conn.execute(
        "INSERT INTO versions(mailbox, version) VALUES (?1, ?2 + 1)
         ON CONFLICT(mailbox) DO UPDATE SET version = max(version + 1, ?2 + 1)",
        params![&mailbox.0[..], floor],
    )?;
    conn.query_row(
        "SELECT version FROM versions WHERE mailbox = ?1",
        [&mailbox.0[..]],
        |r| r.get(0),
    )
}

// Reads that also run inside a transaction (a `Transaction` derefs to its
// `Connection`), so a check and the write it guards are one atomic step
// under the store's lock.

/// A stored submission, by its Submit's oid.
pub fn submission(conn: &Connection, submit: &Oid) -> Result<Option<StoredSubmission>> {
    let row: Option<(Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT receipt, envelopes FROM submissions WHERE submit_oid = ?1",
            [&submit.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row.map(|(receipt, envs)| (receipt, split_blobs(&envs))))
}

/// The sender's mailbox and device of a message this node originated.
pub fn origin_of(conn: &Connection, msg_id: &MessageId) -> Result<Option<(MailboxId, Kid)>> {
    conn.query_row(
        "SELECT mailbox, device FROM origin_msgs WHERE msg_id = ?1",
        [&msg_id.0[..]],
        |r| Ok((MailboxId(arr(r.get(0)?)?), Kid(arr(r.get(1)?)?))),
    )
    .optional()
}

/// The stored ReceiptEnvelopes of an Envelope filed here.
pub fn filed_envelope(conn: &Connection, eid: &Oid) -> Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT receipt FROM filed_envelopes WHERE eid = ?1",
        [&eid.0[..]],
        |r| r.get(0),
    )
    .optional()
}

/// A stored release: its grant and the DeliveryReceipt it answers.
pub fn release(
    conn: &Connection,
    msg_id: &MessageId,
    mailbox: &MailboxId,
    device: &Kid,
    which: u8,
) -> Result<Option<StoredRelease>> {
    conn.query_row(
        "SELECT grant_bytes, delivery FROM releases WHERE msg_id = ?1 AND mailbox = ?2
         AND device = ?3 AND which = ?4",
        params![&msg_id.0[..], &mailbox.0[..], &device.0[..], which],
        |r| {
            Ok(StoredRelease {
                grant: r.get(0)?,
                delivery: r.get(1)?,
            })
        },
    )
    .optional()
}

/// Every DeviceCert held for a device.
pub fn device_certs(conn: &Connection, kid: &Kid) -> Result<Vec<Vec<u8>>> {
    let mut st = conn.prepare("SELECT cert FROM device_certs WHERE kid = ?1")?;
    let rows = st.query_map([&kid.0[..]], |r| r.get(0))?;
    rows.collect()
}

/// A stored Stamp, by the stamped bytes' digest.
pub fn stamp(conn: &Connection, digest: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT stamp FROM stamps WHERE digest = ?1",
        [&digest[..]],
        |r| r.get(0),
    )
    .optional()
}

/// Appends entries to mailbox logs inside a transaction; entries already
/// filed (same dedup key) are skipped. Returns the seq of each, filed now
/// or before.
pub fn append(tx: &Transaction<'_>, entries: &[NewEntry], hlc: u64) -> Result<Vec<u64>> {
    let mut seqs = Vec::with_capacity(entries.len());
    for e in entries {
        if let Some(seq) = tx
            .query_row(
                "SELECT seq FROM logs WHERE mailbox = ?1 AND dedup = ?2",
                params![&e.mailbox.0[..], e.dedup],
                |r| r.get::<_, u64>(0),
            )
            .optional()?
        {
            seqs.push(seq);
            continue;
        }
        let next: Option<u64> = tx
            .query_row(
                "SELECT next_seq FROM log_heads WHERE mailbox = ?1",
                [&e.mailbox.0[..]],
                |r| r.get(0),
            )
            .optional()?;
        let seq = match next {
            Some(n) => n,
            None => {
                let epoch: [u8; 8] = sha2_8(&e.mailbox.0, hlc);
                tx.execute(
                    "INSERT INTO log_heads(mailbox, epoch, next_seq) VALUES (?1, ?2, 1)",
                    params![&e.mailbox.0[..], &epoch[..]],
                )?;
                1
            }
        };
        tx.execute(
            "INSERT INTO logs(mailbox, seq, kind, filed_hlc, body, dedup)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![&e.mailbox.0[..], seq, e.kind, hlc, e.body, e.dedup],
        )?;
        tx.execute(
            "UPDATE log_heads SET next_seq = ?2 WHERE mailbox = ?1",
            params![&e.mailbox.0[..], seq + 1],
        )?;
        seqs.push(seq);
    }
    Ok(seqs)
}

/// The next seq a mailbox's log will use.
pub fn next_seq(tx: &Transaction<'_>, mailbox: &MailboxId) -> Result<u64> {
    Ok(tx
        .query_row(
            "SELECT next_seq FROM log_heads WHERE mailbox = ?1",
            [&mailbox.0[..]],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(1))
}

fn sha2_8(mailbox: &[u8; 16], hlc: u64) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    let d = Sha256::new()
        .chain_update(b"MM1-LOG-EPOCH\0")
        .chain_update(mailbox)
        .chain_update(hlc.to_be_bytes())
        .finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&d[..8]);
    out
}

pub fn put_submission(
    tx: &Transaction<'_>,
    submit: &Oid,
    msg_id: &MessageId,
    receipt: &[u8],
    envelopes: &[Vec<u8>],
    mailbox: &MailboxId,
    device: &Kid,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO submissions(submit_oid, msg_id, receipt, envelopes)
         VALUES (?1, ?2, ?3, ?4)",
        params![&submit.0[..], &msg_id.0[..], receipt, join_blobs(envelopes)],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO origin_msgs(msg_id, mailbox, device) VALUES (?1, ?2, ?3)",
        params![&msg_id.0[..], &mailbox.0[..], &device.0[..]],
    )?;
    Ok(())
}

pub fn has_escrow(tx: &Transaction<'_>, msg_id: &MessageId, mailbox: &MailboxId) -> Result<bool> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM escrow WHERE msg_id = ?1 AND mailbox = ?2",
            params![&msg_id.0[..], &mailbox.0[..]],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

#[allow(clippy::too_many_arguments)]
pub fn put_escrow(
    tx: &Transaction<'_>,
    msg_id: &MessageId,
    mailbox: &MailboxId,
    row: &EscrowRow,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO escrow(msg_id, mailbox, eid, accept_oid, wrap_hash, k2, k3, origin)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            &msg_id.0[..],
            &mailbox.0[..],
            &row.eid.0[..],
            &row.accept_oid.0[..],
            &row.wrap_hash[..],
            &row.k2[..],
            row.k3.as_ref().map(|k| k.to_vec()),
            &row.origin.0[..],
        ],
    )?;
    tx.execute(
        "INSERT INTO filings(msg_id, mailbox) VALUES (?1, ?2)",
        params![&msg_id.0[..], &mailbox.0[..]],
    )?;
    Ok(())
}

pub fn put_filed_envelope(tx: &Transaction<'_>, eid: &Oid, receipt: &[u8]) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO filed_envelopes(eid, receipt) VALUES (?1, ?2)",
        params![&eid.0[..], receipt],
    )?;
    Ok(())
}

pub fn put_release(
    tx: &Transaction<'_>,
    msg_id: &MessageId,
    mailbox: &MailboxId,
    device: &Kid,
    which: u8,
    grant: &[u8],
    delivery: &[u8],
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO releases(msg_id, mailbox, device, which, grant_bytes, delivery)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            &msg_id.0[..],
            &mailbox.0[..],
            &device.0[..],
            which,
            grant,
            delivery
        ],
    )?;
    Ok(())
}

/// Marks a release's receipts as waiting to be sent; in a first release,
/// in the transaction that stores it, so a crash before the send leaves
/// the mark.
pub fn put_release_send(conn: &Connection, key: &ReleaseKey) -> Result<()> {
    let (m, mailbox, device, which) = key;
    conn.execute(
        "INSERT OR IGNORE INTO release_sends(msg_id, mailbox, device, which)
         VALUES (?1, ?2, ?3, ?4)",
        params![&m.0[..], &mailbox.0[..], &device.0[..], which],
    )?;
    Ok(())
}

pub fn put_stamp(tx: &Transaction<'_>, digest: &[u8; 32], stamp: &[u8]) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO stamps(digest, stamp) VALUES (?1, ?2)",
        params![&digest[..], stamp],
    )?;
    Ok(())
}

/// Length-prefixed concatenation, for lists of signed objects in one cell.
fn join_blobs(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for i in items {
        out.extend_from_slice(&(i.len() as u32).to_be_bytes());
        out.extend_from_slice(i);
    }
    out
}

fn split_blobs(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if b.len() < 4 + n {
            break;
        }
        out.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
    out
}
