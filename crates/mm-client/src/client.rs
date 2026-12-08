//! The client: the local mailbox plus the work that moves mail to and from
//! the home node.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, params};
use sha2::{Digest, Sha256};

use crate::address::{normalize_address, parse_address_list};
use crate::backoff::Backoff;
use crate::clock::{Clock, Rng};
use crate::crypto::{
    CountedStatements, CryptoError, GrantCert, IncomingError, MailCrypto, NoStatements, NotCounted,
    OpenedAttachment, OpenedMessage, OwnCert, SealedBlob, SealedVariant, SignatureState,
    StatementInfo, StatementKind, chunk_id, merkle_root,
};
use crate::error::ClientError;
use crate::node::{
    ChunkPiece, DirectoryRecord, EntryBody, HomeNode, IncomingMail, LinkSpeed, LogEntry, NodeError,
    OutgoingReceipt, PullRequest, SentCopy, SyncState,
};
use crate::params::Params;
use crate::search::fts_query;
use crate::store::{Store, blob_id, from_cbor, id_blob, to_cbor};
use crate::types::{
    Attachment, AttachmentState, AttachmentSummary, Certified, Composed, DeliveryState, Draft,
    DraftId, Folder, LocalId, MailboxId, MessageDetail, MessageSummary, Oid, OutboxState,
    RecipientStatus,
};
use crate::vault::KeyVault;
use mm_core::MessageId;

const META_SYNC: &str = "sync_state";
const META_BACKOFF: &str = "backoff";
const META_ACKED: &str = "acked_seq";
const META_ACCOUNT: &str = "account";

/// Most DeliveryReceipts sent in one Release.
const RELEASE_BATCH: usize = 16;

/// How often a certificate the home node has not accepted is published
/// again while connected (design §11.4, v1.4 row 31).
const REPUBLISH_MS: u64 = 10 * 60_000;

/// How long an own certificate's KEM key is kept past its `not_after`
/// (design §9.1: a certificate is live until `not_after` + 30 d).
const OWN_KEY_GRACE_MS: u64 = 30 * 86_400_000;

/// What the user is told when the home node sealed a key to an older
/// certificate of this device after accepting a newer one (§11.4).
const OLDER_KEY_NOTICE: &str = "your server used an older device key for this message";

/// What a certified message says before the user opens it (design §11.5
/// step 1).
const CERTIFIED_WAITING: &str = "A certified message is waiting. Opening it sends the sender a \
     signed receipt, and needs a connection to your server.";

/// What a certified message says once the user opened it, until its key
/// comes.
const CERTIFIED_OPENING: &str = "You opened this certified message, and your signed receipt is \
     kept on this computer. It opens when your server releases its key.";

/// How long a connection's claim to sign a certified open holds off
/// another's (design §11.5): signing takes milliseconds, so an older claim
/// belongs to a connection that stopped before it stored the receipt.
const OPEN_CLAIM_MS: u64 = 60_000;

/// Statuses after which OpenRelease of the same receipt cannot succeed
/// (the receipt is stored and never signed again).
fn permanent_open_status(code: u16) -> bool {
    // Not 2 (unknown operation): a node not yet updated may take op 25
    // later, and the signed receipt waits for it.
    matches!(code, 1 | 3 | 5 | 6 | 7 | 8 | 17 | 18 | 21)
}

/// One of this device's renewed certificates, as [`Client::device_certs`]
/// lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertState {
    pub oid: Oid,
    pub hlc: u64,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    /// When the home node accepted it (op 28 answered 0 or 12): the
    /// renewal is done from then on (design §11.4).
    pub accepted_ms: Option<u64>,
    /// The last status op 28 answered, if it was published.
    pub last_status: Option<u16>,
}

/// Whether the client can reach its home node, as far as it knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Connectivity {
    /// No contact tried yet.
    Unknown,
    /// The last contact succeeded.
    Online { since_ms: u64 },
    /// The last contact failed. The next automatic try is not before
    /// `next_try_ms`.
    Offline {
        since_ms: u64,
        reason: String,
        next_try_ms: u64,
    },
    /// The user chose to work offline: no contact is tried.
    WorkingOffline,
}

impl Connectivity {
    pub fn is_online(&self) -> bool {
        matches!(self, Self::Online { .. })
    }
}

/// A receipt as the client keeps it (see [`Client::receipts`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredReceipt {
    pub oid: Oid,
    pub kind: StatementKind,
    pub mailbox: Option<MailboxId>,
    /// That mailbox's home node, where known: mailbox ids are unique only
    /// per node (design v1.4 row 34 (a)). None for receipts stored before
    /// homes were kept.
    pub home: Option<[u8; 32]>,
    /// The device key id the statement names, where it names one.
    pub device: Option<[u8; 32]>,
    pub at_ms: u64,
    /// The statement as filed; for a read receipt, the sealed capsule.
    pub statement: Vec<u8>,
    pub stamp: Option<Vec<u8>>,
}

/// One sent variant as this device holds it ([`Client::sent_variant`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentVariant {
    /// The recipients it was sealed to: (address, mailbox).
    pub recipients: Vec<(String, MailboxId)>,
    /// The Submission as submitted; `None` on a device that did not seal it.
    pub submission: Option<Vec<u8>>,
    /// On a device that did not seal it: the Sent copy its node filed,
    /// with the key-9 list if the node sent it (design §11.3, "Rebuilding
    /// the Envelopes"). `None` on the sealing device.
    pub sent_copy: Option<SentCopy>,
    /// On the sealing device: the recipients' directory records as they
    /// were when it sealed the variant, whose KeyBundles the wraps were
    /// sealed to. Its evidence names and carries those (design §11.7, keys
    /// 2 and 7), also once a recipient has rotated its keys and the
    /// directory holds only the new ones. Empty on another device, and for
    /// a variant sealed before this device kept them.
    pub sealed_to: Vec<DirectoryRecord>,
}

/// A variant's `keys` column: the SHA-256 of each recipient record it was
/// sealed with, as CBOR byte strings (rows of `sealed_keys`).
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
struct SealedKeys(#[serde(with = "crate::store::serde_bytes_list")] Vec<Vec<u8>>);

/// What one sync pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// A contact with the node was tried.
    pub attempted: bool,
    /// Outbox variants the node signed for.
    pub submitted: usize,
    /// Log entries applied.
    pub pulled: usize,
    /// Received messages opened.
    pub opened: usize,
    /// Receipts handed to the node.
    pub receipts_sent: usize,
    /// More log entries are waiting (the pass stopped at its page limit).
    pub more: bool,
    /// Why the pass stopped early, if it did.
    pub error: Option<String>,
}

/// A message's files, whether its long body is still to come, why it
/// never will, and the long body when it waits for an ask.
type Summaries = (
    Vec<AttachmentSummary>,
    bool,
    Option<String>,
    Option<AttachmentSummary>,
);

/// One user's mailbox on this device.
pub struct Client {
    store: Store,
    node: Box<dyn HomeNode>,
    crypto: Box<dyn MailCrypto>,
    clock: Box<dyn Clock>,
    rng: Box<dyn Rng>,
    params: Params,
    address: String,
    connectivity: Connectivity,
    work_offline: bool,
    /// Unaccepted certificates were published in this session (design
    /// §11.4: at the start of each session, before any Release).
    certs_published: bool,
    /// The directory generation the receipts that wait were last checked
    /// against (design v1.4 row 38); `None` until the first check.
    checked_generation: Option<u64>,
    /// The messages a receipt counted for since the receipts that wait
    /// were last checked: one of theirs may name it. A device's receipt
    /// names only statements about its own message, so only those are
    /// checked again (design v1.4 row 38).
    recheck_due: BTreeSet<[u8; 32]>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("address", &self.address)
            .field("connectivity", &self.connectivity)
            .field("work_offline", &self.work_offline)
            .finish_non_exhaustive()
    }
}

/// Parts the client is built from.
pub struct ClientParts {
    pub node: Box<dyn HomeNode>,
    pub crypto: Box<dyn MailCrypto>,
    pub clock: Box<dyn Clock>,
    pub rng: Box<dyn Rng>,
    pub params: Params,
}

impl std::fmt::Debug for ClientParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientParts")
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

fn join_lines(addrs: &[String]) -> String {
    addrs.join("\n")
}

fn split_lines(s: &str) -> Vec<String> {
    s.lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn snippet(body: &str) -> String {
    let flat: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: String = flat.chars().take(120).collect();
    if flat.chars().count() > 120 {
        out.push('…');
    }
    out
}

fn bounce_text(reason: u8) -> String {
    match reason {
        1 => "it expired before it could be delivered".into(),
        2 => "no such mailbox on their server".into(),
        3 => "their server's key had changed".into(),
        4 => "their identity had changed".into(),
        5 => "their mailbox key had changed".into(),
        6 => "their mailbox is full".into(),
        7 => "it was not collected in time".into(),
        8 => "their server could not open it".into(),
        9 => "refused by their server's policy".into(),
        10 => "rate limited by their server".into(),
        11 => "too large for their server".into(),
        12 => "the recipient was revoked".into(),
        n => format!("returned by a server (reason {n})"),
    }
}

/// Node statuses after which repeating the same request cannot succeed.
/// Anything else (an internal error, an unknown code) is retried with the
/// usual backoff.
fn permanent_submit_status(code: u16) -> bool {
    matches!(
        code,
        1 | 2 | 3 | 6 | 7 | 8 | 13 | 16 | 17 | 18 | 19 | 21 | 22
    )
}

impl Client {
    /// Opens the mailbox of `address` in the database at `path`, creating
    /// it if needed. The database key comes from `vault` (created there on
    /// first use).
    pub fn open(
        path: &Path,
        address: &str,
        vault: &dyn KeyVault,
        mut parts: ClientParts,
    ) -> Result<Self, ClientError> {
        let address = normalize_address(address)?;
        let exists = std::fs::metadata(path).is_ok_and(|m| m.len() > 0);
        let key = match vault.load(&address)? {
            Some(key) => key,
            // A new key would not open the old database: say so rather
            // than shadow the right key with a wrong one.
            None if exists => {
                return Err(ClientError::Vault(crate::vault::VaultError(format!(
                    "the key for {address}'s mailbox is missing from this computer's key store"
                ))));
            }
            None => vault.load_or_create(&address, parts.rng.as_mut())?,
        };
        let store = Store::open(path, &key)?;
        let stored: Option<String> = store.meta_get(META_ACCOUNT)?;
        match stored {
            Some(a) if a != address => {
                return Err(ClientError::Invalid(format!(
                    "this database belongs to {a}, not {address}"
                )));
            }
            Some(_) => {}
            None => Store::meta_set(&store.conn, META_ACCOUNT, &address)?,
        }
        let client = Self {
            store,
            node: parts.node,
            crypto: parts.crypto,
            clock: parts.clock,
            rng: parts.rng,
            params: parts.params,
            address,
            connectivity: Connectivity::Unknown,
            work_offline: false,
            certs_published: false,
            checked_generation: None,
            recheck_due: BTreeSet::new(),
        };
        client.load_own_certs()?;
        client.load_directory()?;
        Ok(client)
    }

    /// Hands the crypto layer the directory records stored for this
    /// device's recipients, so that their receipts verify after a restart
    /// even where the link keeps only the records it needs (§12.9).
    fn load_directory(&self) -> Result<(), ClientError> {
        let mut stmt = self
            .store
            .conn
            .prepare("SELECT address, mailbox, material FROM directory ORDER BY address")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (address, mailbox, material) = row?;
            let Ok(mailbox) = <[u8; 16]>::try_from(mailbox.as_slice()) else {
                continue;
            };
            records.push(DirectoryRecord {
                address,
                mailbox: MailboxId(mailbox),
                material,
            });
        }
        self.crypto.keep_records(&records);
        Ok(())
    }

    // ----- own certificates (design §11.4) -----

    /// Hands the crypto layer this device's renewed certificates and their
    /// keys, after dropping those past `not_after` + 30 d. A key a K3 grant
    /// will still be sealed to (a certified message whose K2 came under
    /// it and that is not open yet, design §11.5) is kept until that
    /// message is settled.
    fn load_own_certs(&self) -> Result<(), ClientError> {
        let now = self.clock.now_ms();
        self.store.conn.execute(
            "DELETE FROM own_certs WHERE not_after < ?1
               AND oid NOT IN (SELECT k2_cert FROM messages
                               WHERE k2_cert IS NOT NULL AND state IN ('certified', 'opening'))",
            [now_i(now.saturating_sub(OWN_KEY_GRACE_MS))],
        )?;
        let certs = self.own_certs()?;
        self.crypto.add_own_certs(&certs);
        Ok(())
    }

    fn own_certs(&self) -> Result<Vec<OwnCert>, ClientError> {
        let mut stmt = self.store.conn.prepare(
            "SELECT oid, cert, secret, hlc, not_before, not_after FROM own_certs ORDER BY hlc",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (oid, cert, secret, hlc, nb, na) = row?;
            out.push(OwnCert {
                oid: Oid(oid_of(&oid)?),
                cert,
                secret,
                hlc: hlc as u64,
                not_before_ms: nb as u64,
                not_after_ms: na as u64,
            });
        }
        Ok(out)
    }

    /// Renews this device's certificate with a fresh KEM key (design
    /// §11.4) and returns the new certificate's `oid`. The new key opens
    /// grants at once; the certificate goes to the home node (PublishKeys,
    /// op 28) at the next sync pass, before any Release, and again at each
    /// session start and every 10 minutes until the node accepts it. The
    /// renewal is done once [`device_certs`](Self::device_certs) shows it
    /// accepted.
    pub fn renew_device(&mut self) -> Result<Oid, ClientError> {
        let now = self.clock.now_ms();
        let cert = self.crypto.renew_device(now)?;
        self.store.conn.execute(
            "INSERT OR IGNORE INTO own_certs
                 (oid, cert, secret, hlc, not_before, not_after, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                cert.oid.0.to_vec(),
                cert.cert,
                cert.secret,
                now_i(cert.hlc),
                now_i(cert.not_before_ms),
                now_i(cert.not_after_ms),
                now_i(now),
            ],
        )?;
        self.crypto.add_own_certs(std::slice::from_ref(&cert));
        Ok(cert.oid)
    }

    /// This device's renewed certificates, oldest first, and whether the
    /// home node has accepted each.
    pub fn device_certs(&self) -> Result<Vec<CertState>, ClientError> {
        let mut stmt = self.store.conn.prepare(
            "SELECT oid, hlc, not_before, not_after, accepted_ms, last_status FROM own_certs
             ORDER BY hlc, not_before, oid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<i64>>(4)?,
                r.get::<_, Option<i64>>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (oid, hlc, nb, na, accepted, status) = row?;
            out.push(CertState {
                oid: Oid(oid_of(&oid)?),
                hlc: hlc as u64,
                not_before_ms: nb as u64,
                not_after_ms: na as u64,
                accepted_ms: accepted.map(|a| a as u64),
                last_status: status.and_then(|s| u16::try_from(s).ok()),
            });
        }
        Ok(out)
    }

    /// The `oid` of the certificate a release first made now should use:
    /// the newest renewal the home node has accepted, else the one this
    /// device enrolled with (design §11.4).
    pub fn current_cert(&self) -> Result<Option<Oid>, ClientError> {
        let accepted = self
            .device_certs()?
            .into_iter()
            .filter(|c| c.accepted_ms.is_some())
            .max_by_key(|c| (c.hlc, c.not_before_ms, c.oid.0));
        Ok(accepted
            .map(|c| c.oid)
            .or_else(|| self.crypto.enrolled_cert()))
    }

    /// Publishes the renewed certificates the home node has not accepted
    /// (PublishKeys, op 28): at the start of each session, before any
    /// Release, and every 10 minutes while connected, until the answer is
    /// success (design §11.4, v1.4 row 31). Status 23 (not yet valid at
    /// the node's clock) leaves it waiting; so does any other refusal.
    fn publish_certs(&mut self) -> Result<(), Halt> {
        let now = self.clock.now_ms();
        let pending: Vec<(Vec<u8>, Vec<u8>, Option<i64>)> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT oid, cert, last_publish_ms FROM own_certs
                 WHERE accepted_ms IS NULL AND not_after >= ?1 ORDER BY hlc",
            )?;
            stmt.query_map([now_i(now)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        let due: Vec<(Vec<u8>, Vec<u8>)> = pending
            .into_iter()
            .filter(|(_, _, last)| {
                !self.certs_published
                    || last.is_none_or(|t| now.saturating_sub(t as u64) >= REPUBLISH_MS)
            })
            .map(|(oid, cert, _)| (oid, cert))
            .collect();
        if due.is_empty() {
            self.certs_published = true;
            return Ok(());
        }
        let objects: Vec<Vec<u8>> = due.iter().map(|(_, c)| c.clone()).collect();
        let results = match self.node.publish_keys(&objects) {
            Ok(r) => r,
            Err(e) if halts(&e) => return Err(Halt::Node(e)),
            // A refusal of the whole call counts for each certificate, and
            // waits as status 23 does.
            Err(NodeError::Status { code, .. }) => vec![code; due.len()],
            Err(_) => vec![15; due.len()],
        };
        let tx = self.store.conn.transaction()?;
        for ((oid, _), code) in due.iter().zip(results) {
            let accepted = matches!(code, 0 | 12);
            tx.execute(
                "UPDATE own_certs SET last_publish_ms = ?2, last_status = ?3,
                     accepted_ms = CASE WHEN ?4 THEN ?2 ELSE accepted_ms END
                 WHERE oid = ?1",
                params![oid, now_i(now), i64::from(code), accepted],
            )?;
        }
        tx.commit()?;
        self.certs_published = true;
        Ok(())
    }

    /// The design's notice (§11.4, v1.4 row 31): the node had accepted a
    /// newer certificate of this device before the first Release for this
    /// message went out, that certificate was valid when the node signed
    /// the release, and the grant was sealed to an older one.
    fn used_older_key(
        &self,
        first_release_ms: Option<u64>,
        granted: &GrantCert,
    ) -> Result<bool, ClientError> {
        let Some(first) = first_release_ms else {
            return Ok(false);
        };
        Ok(self.device_certs()?.iter().any(|c| {
            c.accepted_ms.is_some_and(|a| a <= first)
                && (c.hlc, c.not_before_ms, c.oid.0) > granted.rank()
                && c.not_before_ms <= granted.release_ms
                && granted.release_ms <= c.not_after_ms
        }))
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    pub fn connectivity(&self) -> &Connectivity {
        &self.connectivity
    }

    /// Stops (or resumes) all contact with the node.
    pub fn set_work_offline(&mut self, offline: bool) {
        self.work_offline = offline;
        self.connectivity = if offline {
            Connectivity::WorkingOffline
        } else {
            Connectivity::Unknown
        };
    }

    pub fn work_offline(&self) -> bool {
        self.work_offline
    }

    /// The sync cursor, if the client has pulled before.
    pub fn sync_state(&self) -> Result<Option<SyncState>, ClientError> {
        self.store.meta_get(META_SYNC)
    }

    /// The retry state toward the node: consecutive failures and the
    /// earliest time of the next automatic try.
    pub fn retry_state(&self) -> Result<Backoff, ClientError> {
        self.backoff()
    }

    fn backoff(&self) -> Result<Backoff, ClientError> {
        Ok(self.store.meta_get(META_BACKOFF)?.unwrap_or_default())
    }

    // ----- Reading ------------------------------------------------------

    /// Messages in a folder, newest first.
    pub fn list(&self, folder: Folder) -> Result<Vec<MessageSummary>, ClientError> {
        let filter = match folder {
            Folder::Inbox => "m.folder = 'inbox'",
            Folder::Sent => "m.folder = 'sent' AND m.state = 'sent'",
            Folder::Outbox => "m.folder = 'sent' AND m.state = 'outgoing'",
        };
        let sql = format!(
            "SELECT m.id FROM messages m WHERE {filter} ORDER BY m.date_ms DESC, m.id DESC"
        );
        let ids = self.ids(&sql, [])?;
        ids.into_iter().map(|id| self.summary(id)).collect()
    }

    /// Full-text search over every message on this device.
    pub fn search(&self, query: &str) -> Result<Vec<MessageSummary>, ClientError> {
        let Some(expr) = fts_query(query) else {
            return Ok(Vec::new());
        };
        let ids = self.ids(
            "SELECT m.id FROM messages_fts f JOIN messages m ON m.id = f.rowid
             WHERE messages_fts MATCH ?1
             ORDER BY bm25(messages_fts), m.date_ms DESC LIMIT 200",
            [expr],
        )?;
        ids.into_iter().map(|id| self.summary(id)).collect()
    }

    fn ids<P: rusqlite::Params>(&self, sql: &str, p: P) -> Result<Vec<LocalId>, ClientError> {
        let mut stmt = self.store.conn.prepare(sql)?;
        let rows = stmt.query_map(p, |r| r.get::<_, i64>(0))?;
        Ok(rows
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(LocalId)
            .collect())
    }

    /// Work this device still has in hand for a sync pass: messages waiting
    /// for recipients' keys, sealed variants not yet signed for, received
    /// mail not yet opened (new, or waiting for its release), and receipts
    /// not yet handed to the node. Zero when a pass would move nothing of
    /// its own; mail the node holds and this device has not pulled yet is
    /// not counted (a pass's report shows it).
    pub fn backlog(&self) -> Result<usize, ClientError> {
        let n: i64 = self.store.conn.query_row(
            "SELECT (SELECT count(*) FROM outbox WHERE state = 'awaiting_keys')
                  + (SELECT count(*) FROM submissions WHERE state = 'sealed')
                  + (SELECT count(*) FROM messages
                     WHERE folder = 'inbox' AND state IN ('new', 'awaiting_release'))
                  + (SELECT count(*) FROM send_queue)",
            [],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Counts for the folder list: unseen inbox mail, and mail waiting to go.
    pub fn counts(&self) -> Result<(usize, usize), ClientError> {
        let unseen: i64 = self.store.conn.query_row(
            "SELECT count(*) FROM messages WHERE folder = 'inbox' AND seen = 0",
            [],
            |r| r.get(0),
        )?;
        let waiting: i64 = self.store.conn.query_row(
            "SELECT count(*) FROM messages WHERE folder = 'sent' AND state = 'outgoing'",
            [],
            |r| r.get(0),
        )?;
        Ok((
            usize::try_from(unseen).unwrap_or(0),
            usize::try_from(waiting).unwrap_or(0),
        ))
    }

    fn summary(&self, id: LocalId) -> Result<MessageSummary, ClientError> {
        let d = self.detail(id)?;
        let counterpart = match d.folder {
            Folder::Inbox => d.from.clone(),
            Folder::Sent | Folder::Outbox => {
                let mut all = d.to.clone();
                all.extend(d.cc.iter().cloned());
                all.join(", ")
            }
        };
        let seen: bool =
            self.store
                .conn
                .query_row("SELECT seen FROM messages WHERE id = ?1", [id.0], |r| {
                    r.get(0)
                })?;
        let delivery = match d.folder {
            Folder::Inbox => None,
            _ => Some(least_advanced(&d.recipients)),
        };
        Ok(MessageSummary {
            id: d.id,
            msg_id: d.msg_id,
            folder: d.folder,
            counterpart,
            subject: d.subject.clone(),
            snippet: if d.locked_reason.is_some() {
                String::new()
            } else {
                snippet(&d.body)
            },
            date_ms: d.date_ms,
            seen,
            locked: d.locked_reason.is_some(),
            signature: d.signature,
            delivery,
            attachments: d.attachments.len(),
            certified: d.certified,
        })
    }

    /// One message, for the reader. Does not mark it seen.
    pub fn message(&self, id: LocalId) -> Result<MessageDetail, ClientError> {
        self.detail(id)
    }

    /// Every receipt held for one sent variant, oldest first: the
    /// statements as filed (a read capsule as it came) and their Stamps,
    /// for evidence and for tools that check the chain.
    pub fn receipts(&self, msg_id: &MessageId) -> Result<Vec<StoredReceipt>, ClientError> {
        type Row = (
            Vec<u8>,
            String,
            Option<i64>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            i64,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
        );
        let mut stmt = self.store.conn.prepare(
            "SELECT oid, kind, code, mailbox, device, at_ms, statement, stamp, home FROM receipts
             WHERE msg_id = ?1 ORDER BY at_ms, rowid",
        )?;
        let rows: Vec<Row> = stmt
            .query_map([id_blob(msg_id)], |r| {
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
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows
            .into_iter()
            .filter_map(
                |(oid, kind, code, mailbox, device, at_ms, statement, stamp, home)| {
                    Some(StoredReceipt {
                        oid: Oid(oid.try_into().ok()?),
                        kind: statement_kind_from_tag(&kind, code)?,
                        mailbox: mailbox.and_then(|m| m.try_into().ok()).map(MailboxId),
                        home: home.and_then(|h| h.try_into().ok()),
                        device: device.and_then(|d| d.try_into().ok()),
                        at_ms: u64::try_from(at_ms).unwrap_or(0),
                        statement,
                        stamp,
                    })
                },
            )
            .collect())
    }

    /// One sent variant as this device holds it: the recipients it was
    /// sealed to, and the Submission bytes exactly as submitted (design
    /// §11.3), from which the device rebuilds its Envelopes and exports
    /// evidence. The Submission is `None` on a device that did not seal the
    /// variant (it holds the Sent copy), and `None` overall for an unknown
    /// variant.
    pub fn sent_variant(&self, msg_id: &MessageId) -> Result<Option<SentVariant>, ClientError> {
        type Row = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
        let row: Option<Row> = self
            .store
            .conn
            .query_row(
                "SELECT recipients, submission, keys FROM submissions WHERE msg_id = ?1",
                [id_blob(msg_id)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((recipients, submission, keys)) = row else {
            return Ok(None);
        };
        let sent_copy = if submission.is_empty() {
            self.store.meta_get(&sent_copy_key(msg_id))?
        } else {
            None
        };
        let mut sealed_to = Vec::new();
        if let Some(keys) = keys {
            let SealedKeys(digests) = from_cbor(&keys)?;
            for digest in digests {
                let row: Option<(String, Vec<u8>, Vec<u8>)> = self
                    .store
                    .conn
                    .query_row(
                        "SELECT address, mailbox, material FROM sealed_keys WHERE digest = ?1",
                        [digest.as_slice()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((address, mailbox, material)) = row else {
                    continue;
                };
                let mailbox = <[u8; 16]>::try_from(mailbox.as_slice())
                    .map_err(|_| ClientError::Store("bad stored mailbox id".into()))?;
                sealed_to.push(DirectoryRecord {
                    address,
                    mailbox: MailboxId(mailbox),
                    material,
                });
            }
        }
        Ok(Some(SentVariant {
            recipients: from_cbor(&recipients)?,
            submission: (!submission.is_empty()).then_some(submission),
            sent_copy,
            sealed_to,
        }))
    }

    /// The content ids of a sent message's variants (one, plus one per Bcc
    /// recipient), once sealed.
    pub fn variants(&self, id: LocalId) -> Result<Vec<MessageId>, ClientError> {
        let mut stmt = self.store.conn.prepare(
            "SELECT s.msg_id FROM submissions s JOIN messages m ON m.outbox_id = s.outbox_id
             WHERE m.id = ?1 ORDER BY s.rowid",
        )?;
        let rows: Vec<Vec<u8>> = stmt
            .query_map([id.0], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        rows.iter().map(|b| blob_id(b)).collect()
    }

    fn detail(&self, id: LocalId) -> Result<MessageDetail, ClientError> {
        type Row = (
            Option<Vec<u8>>,
            String,
            String,
            Option<i64>,
            String,
            String,
            String,
            String,
            String,
            i64,
            bool,
            bool,
            Option<Vec<u8>>,
            Option<String>,
        );
        let row: Option<Row> = self
            .store
            .conn
            .query_row(
                "SELECT msg_id, folder, state, outbox_id, from_addr, to_addrs, cc_addrs, subject,
                        body, date_ms, read_requested, read_sent, signature, note
                 FROM messages WHERE id = ?1",
                [id.0],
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
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                        r.get(13)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            msg_id,
            folder,
            state,
            outbox_id,
            from,
            to,
            cc,
            subject,
            body,
            date_ms,
            read_requested,
            read_sent,
            signature,
            note,
        )) = row
        else {
            return Err(ClientError::NotFound);
        };
        let msg_id = msg_id.as_deref().map(blob_id).transpose()?;
        let opened: Option<Vec<u8>> = self.store.conn.query_row(
            "SELECT opened FROM messages WHERE id = ?1",
            [id.0],
            |r| r.get(0),
        )?;
        let oid = opened
            .as_deref()
            .map(from_cbor::<OpenedMessage>)
            .transpose()?
            .map(|m| m.oid);
        let signature = match signature {
            Some(bytes) => from_cbor(&bytes)?,
            None => SignatureState::Unverified("not opened yet".into()),
        };
        let notice = (folder == "inbox" && state == "open")
            .then(|| note.clone())
            .flatten();
        let rejected_code = (folder == "inbox" && state == "rejected")
            .then(|| note.as_deref().and_then(rejection_code))
            .flatten();
        let mut not_counted = Vec::new();
        let (attachments, body_pending, body_failed, body_waits) =
            self.attachment_summaries(id.0)?;
        let mut problem = None;
        let (k3_required, open_signed): (bool, bool) = if folder == "inbox" {
            let (incoming, signed): (Option<Vec<u8>>, bool) = self.store.conn.query_row(
                "SELECT incoming, open_receipt IS NOT NULL FROM messages WHERE id = ?1",
                [id.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let k3 = incoming
                .as_deref()
                .and_then(|b| from_cbor::<IncomingMail>(b).ok())
                .is_some_and(|m| m.k3_required);
            (k3, signed)
        } else {
            (false, false)
        };
        let certified = match state.as_str() {
            _ if !k3_required => None,
            "open" => Some(Certified::Opened),
            "opening" => Some(Certified::Opening),
            "new" | "awaiting_release" | "certified" if open_signed => Some(Certified::Opening),
            "new" | "awaiting_release" | "certified" => Some(Certified::Waiting),
            _ => None,
        };
        let (folder, locked_reason, recipients, outbox) = if folder == "inbox" {
            let with_note = |text: &str| match &note {
                Some(n) => format!("{text} Last try: {n}"),
                None => text.to_owned(),
            };
            let locked = match (state.as_str(), certified) {
                ("open", _) => None,
                (_, Some(Certified::Waiting)) => Some(with_note(CERTIFIED_WAITING)),
                (_, Some(Certified::Opening)) => Some(with_note(CERTIFIED_OPENING)),
                ("new" | "awaiting_release", _) => Some(note.unwrap_or_else(|| {
                    "waiting for your server to release this message's key".into()
                })),
                ("rejected", _) => Some(format!(
                    "this device refused the message: {}",
                    note.unwrap_or_default()
                )),
                _ => Some(note.unwrap_or_else(|| "this message cannot be opened".into())),
            };
            // A long body still on its way, or lost, keeps the message
            // shut: it is not shown (or receipted as read) half there.
            let locked =
                locked
                    .or(body_failed.map(|why| format!("its text cannot be fetched: {why}")))
                    .or(body_waits.as_ref().map(|_| {
                        "its text is long and your connection is slow, so it is fetched only \
                     when you ask for it"
                            .into()
                    }))
                    .or(body_pending
                        .then(|| "its text is still being fetched from your server".into()));
            (Folder::Inbox, locked, Vec::new(), None)
        } else {
            let outbox_id = outbox_id.unwrap_or(0);
            let outbox = self.outbox_state(outbox_id)?;
            if state != "sent" {
                problem = self.outbox_problem(outbox_id)?;
            }
            let recipients = self.recipient_statuses(outbox_id, &outbox, &to, &cc)?;
            not_counted = self.unnamed_not_counted(outbox_id)?;
            let folder = if state == "sent" {
                Folder::Sent
            } else {
                Folder::Outbox
            };
            (folder, None, recipients, Some(outbox))
        };
        Ok(MessageDetail {
            id,
            msg_id,
            oid,
            folder,
            from,
            to: split_lines(&to),
            cc: split_lines(&cc),
            subject,
            body,
            date_ms: u64::try_from(date_ms).unwrap_or(0),
            signature,
            locked_reason,
            certified,
            notice,
            rejected_code,
            read_receipt_requested: read_requested,
            read_receipt_sent: read_sent,
            recipients,
            not_counted,
            outbox,
            problem,
            attachments,
            body_pending,
            body_waits,
        })
    }

    /// Why receipts kept for a sent message do not count, for those not
    /// settled to one of its recipients, so no recipient's line shows them
    /// (design v1.4 row 38).
    fn unnamed_not_counted(&self, outbox_id: i64) -> Result<Vec<String>, ClientError> {
        type Variant = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
        let variants: Vec<Variant> = self
            .store
            .conn
            .prepare("SELECT msg_id, recipients, homes FROM submissions WHERE outbox_id = ?1")?
            .query_map([outbox_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        for (msg_id, recipients, homes) in variants {
            let recipients: Vec<(String, MailboxId)> = from_cbor(&recipients)?;
            let homes: Vec<(String, [u8; 32])> = match homes {
                Some(h) => from_cbor(&h)?,
                None => Vec::new(),
            };
            for n in self.not_counted(&msg_id)? {
                let shown = recipients.iter().any(|(address, mailbox)| {
                    let home = homes.iter().find(|(a, _)| a == address).map(|(_, h)| *h);
                    n.names(mailbox, home)
                });
                if !shown && !out.contains(&n.line) {
                    out.push(n.line);
                }
            }
        }
        Ok(out)
    }

    /// Why an outgoing message has not left yet, when something other
    /// than the link holds it: it could not be sealed, a lookup was
    /// refused, or the server refused a variant for now.
    fn outbox_problem(&self, outbox_id: i64) -> Result<Option<String>, ClientError> {
        let (state, error): (String, Option<String>) = self.store.conn.query_row(
            "SELECT state, error FROM outbox WHERE id = ?1",
            [outbox_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if state == "failed" || state == "submitted" {
            return Ok(None);
        }
        if let Some(e) = error {
            return Ok(Some(e));
        }
        let held: Option<String> = self
            .store
            .conn
            .query_row(
                "SELECT last_error FROM submissions
                 WHERE outbox_id = ?1 AND state = 'sealed' AND last_error IS NOT NULL
                 ORDER BY rowid LIMIT 1",
                [outbox_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(held)
    }

    /// A message's files for the reader, whether its long body is still to
    /// come, why it never will, if so, and the long body when it waits for
    /// the user's ask.
    fn attachment_summaries(&self, message_id: i64) -> Result<Summaries, ClientError> {
        type Row = (
            i64,
            String,
            String,
            i64,
            bool,
            Option<Vec<u8>>,
            i64,
            bool,
            Option<String>,
            bool,
            bool,
            i64,
        );
        let mut stmt = self.store.conn.prepare(
            "SELECT a.idx, a.name, a.mime, a.size, a.data IS NOT NULL, a.root, a.count,
                    a.long_body, a.note, a.on_request AND NOT a.asked, a.failed, a.chunk_size
             FROM attachments a WHERE a.message_id = ?1 ORDER BY a.idx",
        )?;
        let rows: Vec<Row> = stmt
            .query_map([message_id], |r| {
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
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        let mut out = Vec::new();
        let mut body_pending = false;
        let mut body_failed = None;
        let mut body_waits = None;
        for (idx, name, mime, size, ready, root, count, long_body, note, waits, failed, chunk) in
            rows
        {
            let state = if ready {
                AttachmentState::Ready
            } else if failed {
                AttachmentState::Failed(
                    note.clone().unwrap_or_else(|| "it cannot be opened".into()),
                )
            } else {
                let held: i64 = match &root {
                    Some(root) => self.store.conn.query_row(
                        "SELECT count(*) FROM blob_chunks WHERE root = ?1 AND complete = 1",
                        [root],
                        |r| r.get(0),
                    )?,
                    None => 0,
                };
                let chunks_held = u64::try_from(held).unwrap_or(0);
                let chunks = u64::try_from(count).unwrap_or(0);
                if waits {
                    AttachmentState::OnRequest {
                        chunks_held,
                        chunks,
                    }
                } else {
                    AttachmentState::Fetching {
                        chunks_held,
                        chunks,
                    }
                }
            };
            // What the fetch still takes over the link at most: the chunks
            // not here, at their stated size.
            let download_bytes = match state {
                AttachmentState::Fetching {
                    chunks_held,
                    chunks,
                }
                | AttachmentState::OnRequest {
                    chunks_held,
                    chunks,
                } => chunks
                    .saturating_sub(chunks_held)
                    .saturating_mul(u64::try_from(chunk).unwrap_or(0)),
                _ => 0,
            };
            if long_body {
                // The body itself, not a file: shown once it is here.
                match state {
                    AttachmentState::Failed(why) => body_failed = Some(why),
                    AttachmentState::Fetching { .. } => body_pending = true,
                    AttachmentState::OnRequest { .. } => {
                        body_pending = true;
                        if body_waits.is_none() {
                            body_waits = Some(AttachmentSummary {
                                index: u32::try_from(idx).unwrap_or(u32::MAX),
                                name,
                                mime,
                                size: u64::try_from(size).unwrap_or(0),
                                download_bytes,
                                state,
                                note: None,
                            });
                        }
                    }
                    AttachmentState::Ready => {}
                }
                continue;
            }
            let note = if matches!(state, AttachmentState::Fetching { .. }) {
                note
            } else {
                None
            };
            out.push(AttachmentSummary {
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                name,
                mime,
                size: u64::try_from(size).unwrap_or(0),
                download_bytes,
                state,
                note,
            });
        }
        Ok((out, body_pending, body_failed, body_waits))
    }

    /// One file of a message, once held on this device (always, for mail
    /// this device sent; for received mail, once fetched and opened).
    pub fn attachment(&self, id: LocalId, index: u32) -> Result<Attachment, ClientError> {
        type Row = (String, String, Option<Vec<u8>>, Option<String>, bool, bool);
        let row: Option<Row> = self
            .store
            .conn
            .query_row(
                "SELECT name, mime, data, note, failed, on_request AND NOT asked
                 FROM attachments
                 WHERE message_id = ?1 AND idx = ?2 AND long_body = 0",
                params![id.0, i64::from(index)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let Some((name, mime, data, note, failed, waits)) = row else {
            return Err(ClientError::NotFound);
        };
        match data {
            Some(data) => Ok(Attachment { name, mime, data }),
            None if failed => Err(ClientError::Invalid(format!(
                "{name} cannot be opened: {}",
                note.unwrap_or_default()
            ))),
            None if waits => Err(ClientError::Invalid(format!(
                "{name} is not here yet: your connection is slow, so it is fetched only \
                 when you ask for it"
            ))),
            None => Err(ClientError::Invalid(format!(
                "{name} is not here yet; it is being fetched from your server"
            ))),
        }
    }

    /// The user asks for one file of a received message, or for its long
    /// body when that waits ([`MessageDetail::body_waits`]): it is fetched by
    /// the next sync passes, whatever the link, ahead of files nobody asked
    /// for (design §14.1, §14.2), and resumes where a cut left it. The ask
    /// is kept on this device, so it holds over a dropped link and a
    /// restart. The app starts a sync after it; this call only records it.
    /// A file already here, or already asked for, is left as it is.
    pub fn request_attachment(&mut self, id: LocalId, index: u32) -> Result<(), ClientError> {
        let row: Option<(bool, bool)> = self
            .store
            .conn
            .query_row(
                "SELECT data IS NOT NULL, failed FROM attachments
                 WHERE message_id = ?1 AND idx = ?2",
                params![id.0, i64::from(index)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            None => Err(ClientError::NotFound),
            Some((true, _)) => Ok(()),
            Some((false, true)) => Err(ClientError::Invalid(
                "this file cannot be fetched or opened".into(),
            )),
            Some((false, false)) => {
                self.store.conn.execute(
                    "UPDATE attachments SET asked = 1 WHERE message_id = ?1 AND idx = ?2",
                    params![id.0, i64::from(index)],
                )?;
                Ok(())
            }
        }
    }

    fn outbox_state(&self, outbox_id: i64) -> Result<OutboxState, ClientError> {
        let (state, missing, error): (String, String, Option<String>) = self.store.conn.query_row(
            "SELECT state, missing, error FROM outbox WHERE id = ?1",
            [outbox_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(match state.as_str() {
            "awaiting_keys" => OutboxState::AwaitingKeys {
                missing: split_lines(&missing),
            },
            "sealed" => OutboxState::Sealed,
            "submitted" => OutboxState::Submitted,
            _ => OutboxState::Failed(error.unwrap_or_else(|| "unknown error".into())),
        })
    }

    fn recipient_statuses(
        &self,
        outbox_id: i64,
        outbox: &OutboxState,
        to: &str,
        cc: &str,
    ) -> Result<Vec<RecipientStatus>, ClientError> {
        let composed: Composed = {
            let bytes: Vec<u8> = self.store.conn.query_row(
                "SELECT composed FROM outbox WHERE id = ?1",
                [outbox_id],
                |r| r.get(0),
            )?;
            from_cbor(&bytes)?
        };
        let _ = (to, cc);
        let all = composed.all_recipients();
        // Not sealed yet for a reason other than missing keys: say why.
        let unsealed_why: Option<String> = self
            .store
            .conn
            .query_row(
                "SELECT error FROM outbox WHERE id = ?1 AND state = 'awaiting_keys'",
                [outbox_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        // Variant by variant: which recipients it went to, whether the
        // origin signed for it, and the receipts kept for it that do not
        // count.
        let mut stmt = self.store.conn.prepare(
            "SELECT msg_id, recipients, state, last_error, homes FROM submissions
             WHERE outbox_id = ?1",
        )?;
        let variants = stmt
            .query_map([outbox_id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<Vec<u8>>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut parsed = Vec::with_capacity(variants.len());
        for (msg_id, recipients, sub_state, last_error, homes) in variants {
            let recipients: Vec<(String, MailboxId)> = from_cbor(&recipients)?;
            // The recipient is (home node, mailbox); a variant stored
            // before homes were kept has none (design v1.4 row 34 (a)).
            let homes: Vec<(String, [u8; 32])> = match homes {
                Some(h) => from_cbor(&h)?,
                None => Vec::new(),
            };
            let not_counted = self.not_counted(&msg_id)?;
            parsed.push((
                msg_id,
                recipients,
                sub_state,
                last_error,
                homes,
                not_counted,
            ));
        }
        let mut out = Vec::new();
        for address in all {
            let mut state = DeliveryState::Waiting;
            let mut not_counted = Vec::new();
            for (msg_id, recipients, sub_state, last_error, homes, kept) in &parsed {
                let Some((_, mailbox)) = recipients.iter().find(|(a, _)| *a == address) else {
                    continue;
                };
                let home = homes.iter().find(|(a, _)| *a == address).map(|(_, h)| *h);
                // Receipts kept for this variant that do not count, and why:
                // those settled to this recipient (design v1.4 row 38).
                for n in kept {
                    if n.names(mailbox, home) && !not_counted.contains(&n.line) {
                        not_counted.push(n.line.clone());
                    }
                }
                if let OutboxState::Failed(_) = outbox {
                    continue;
                }
                state = if sub_state == "failed" {
                    DeliveryState::Failed(
                        last_error
                            .clone()
                            .unwrap_or_else(|| "refused by your server".into()),
                    )
                } else if sub_state == "sealed"
                    && let Some(why) = last_error
                {
                    DeliveryState::Held(why.clone())
                } else {
                    self.state_from_receipts(msg_id, mailbox, home, sub_state == "submitted")?
                };
            }
            if let OutboxState::Failed(why) = outbox {
                state = DeliveryState::Failed(why.clone());
            }
            if state == DeliveryState::Waiting
                && let Some(why) = &unsealed_why
            {
                state = DeliveryState::Held(why.clone());
            }
            out.push(RecipientStatus {
                address,
                state,
                not_counted,
            });
        }
        Ok(out)
    }

    /// The state of the recipient (`home`, `mailbox`) of one variant, from
    /// its receipts. Mailbox ids are unique only per node, so a receipt
    /// about a namesake on another node never counts here (design v1.4 row
    /// 34 (a)); only where either side was stored without its home does
    /// the mailbox alone decide, as it did before.
    fn state_from_receipts(
        &self,
        msg_id: &[u8],
        mailbox: &MailboxId,
        home: Option<[u8; 32]>,
        submitted: bool,
    ) -> Result<DeliveryState, ClientError> {
        let mut stmt = self
            .store
            .conn
            .prepare("SELECT kind, code, mailbox, device, home FROM receipts WHERE msg_id = ?1")?;
        let rows = stmt
            .query_map([msg_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    (
                        r.get::<_, Option<Vec<u8>>>(2)?,
                        r.get::<_, Option<Vec<u8>>>(4)?,
                    ),
                    r.get::<_, Option<Vec<u8>>>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mine = |(m, h): &(Option<Vec<u8>>, Option<Vec<u8>>)| {
            m.as_deref() == Some(&mailbox.0[..])
                && match (home, h) {
                    (Some(home), Some(h)) => h.as_slice() == home.as_slice(),
                    _ => true,
                }
        };
        let mut sent = submitted;
        let mut accepted = false;
        let mut read = false;
        let mut devices: Vec<Vec<u8>> = Vec::new();
        let mut bounced: Option<String> = None;
        let mut bounced_all: Option<String> = None;
        let mut refused: Option<String> = None;
        let reason = |code: &Option<i64>| u8::try_from(code.unwrap_or(0)).unwrap_or(0);
        for (kind, code, mb, device) in &rows {
            match kind.as_str() {
                "submission" => sent = true,
                "bounce" if mine(mb) => bounced = Some(bounce_text(reason(code))),
                // A bounce naming no mailbox is about the whole variant.
                "bounce" if mb.0.is_none() => bounced_all = Some(bounce_text(reason(code))),
                "rejected" if mine(mb) => {
                    refused = Some(format!(
                        "their device refused it (reason code {})",
                        code.unwrap_or(0)
                    ));
                }
                "accept" if mine(mb) => accepted = true,
                "delivery" if mine(mb) => {
                    let d = device.clone().unwrap_or_default();
                    if !devices.contains(&d) {
                        devices.push(d);
                    }
                }
                // A certified open (status 2) is signed before the message
                // is even checked, so it is no proof of reading (§11.5):
                // the status-1 receipt on display is.
                "read" if mine(mb) => read = true,
                _ => {}
            }
        }
        // What a device signed outranks a server's word; a bounce for the
        // whole variant does not undo a recipient's own accept.
        Ok(if read {
            DeliveryState::Read
        } else if !devices.is_empty() {
            DeliveryState::Delivered(u32::try_from(devices.len()).unwrap_or(u32::MAX))
        } else if let Some(why) = refused.or(bounced) {
            DeliveryState::Failed(why)
        } else if let Some(why) = bounced_all.filter(|_| !accepted) {
            DeliveryState::Failed(why)
        } else if accepted {
            DeliveryState::Accepted
        } else if sent {
            DeliveryState::Sent
        } else {
            DeliveryState::Waiting
        })
    }

    /// Shows a message: marks it seen and, if the sender asked and this
    /// device has not yet, signs a read receipt and queues it for the node
    /// (§11.5). Works offline; the receipt goes out with the next sync.
    /// A receipt that cannot be made yet, because the sender's keys are
    /// not known here (a device on a slow link looks them up only when it
    /// needs them, §12.9), is made by a later sync pass instead.
    pub fn open_message(&mut self, id: LocalId) -> Result<MessageDetail, ClientError> {
        let detail = self.detail(id)?;
        if detail.folder != Folder::Inbox || detail.locked_reason.is_some() {
            return Ok(detail);
        }
        self.store
            .conn
            .execute("UPDATE messages SET seen = 1 WHERE id = ?1", [id.0])?;
        if detail.read_receipt_requested && !detail.read_receipt_sent {
            match self.queue_read_receipt(id) {
                Ok(()) | Err(ClientError::Crypto(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.detail(id)
    }

    /// Signs the read receipt of an opened message and queues it for the
    /// node.
    fn queue_read_receipt(&mut self, id: LocalId) -> Result<(), ClientError> {
        let (incoming, opened, delivery): (Vec<u8>, Vec<u8>, Vec<u8>) = self.store.conn.query_row(
            "SELECT incoming, opened, delivery_receipt FROM messages WHERE id = ?1",
            [id.0],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let incoming: IncomingMail = from_cbor(&incoming)?;
        let opened: OpenedMessage = from_cbor(&opened)?;
        let receipt =
            self.crypto
                .read_receipt(&incoming, &opened, &delivery, &mut self.store.counter())?;
        let now = self.clock.now_ms();
        let tx = self.store.conn.transaction()?;
        tx.execute(
            "INSERT INTO send_queue (msg_id, receipt, created_ms) VALUES (?1, ?2, ?3)",
            params![id_blob(&incoming.msg_id), to_cbor(&receipt), now_i(now)],
        )?;
        tx.execute("UPDATE messages SET read_sent = 1 WHERE id = ?1", [id.0])?;
        tx.commit()?;
        Ok(())
    }

    /// Signs and queues a read receipt for an opened Inbox message, whether
    /// or not its sender asked for one or one went already. Only for the
    /// acceptance run, whose crypto then signs a lie in its place.
    #[cfg(feature = "fault-hooks")]
    pub fn force_read_receipt(&mut self, id: LocalId) -> Result<(), ClientError> {
        let detail = self.detail(id)?;
        if detail.folder != Folder::Inbox || detail.locked_reason.is_some() {
            return Err(ClientError::Invalid("not an opened Inbox message".into()));
        }
        self.queue_read_receipt(id)
    }

    /// The user opens a certified-read message (design §11.5 step 2): this
    /// device signs the status-2 ReadReceipt that says it opens it, and
    /// stores it; the next sync pass hands it to the home node
    /// (OpenRelease), which releases the last part of the key, and opens
    /// the message. Works offline: the open finishes when the node is
    /// reachable, without asking the user again.
    ///
    /// The receipt is a signed, non-repudiable statement, so it is signed
    /// at most once per message: only here, on the user's own action, never
    /// by a sync pass; a second call (a double click, another window) signs
    /// nothing; and a repeat to the node after a lost answer sends the
    /// stored bytes. Mail that did not ask for certified read is refused.
    pub fn open_certified(&mut self, id: LocalId) -> Result<MessageDetail, ClientError> {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> = self
            .store
            .conn
            .query_row(
                "SELECT incoming, delivery_receipt
                 FROM messages WHERE id = ?1 AND folder = 'inbox' AND incoming IS NOT NULL",
                [id.0],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((incoming, delivery)) = row else {
            return Err(ClientError::NotFound);
        };
        let incoming: IncomingMail = from_cbor(&incoming)?;
        if !incoming.k3_required {
            return Err(ClientError::Invalid(
                "this message did not ask for certified read".into(),
            ));
        }
        let Some(delivery) = delivery else {
            return Err(ClientError::Invalid(
                "this message has not been checked on this device yet: try again after the next sync"
                    .into(),
            ));
        };
        // Claim the signing: only a message this device has checked and not
        // opened or refused, with no stored receipt, and only one connection
        // to this mailbox at a time. A claim left by a connection that
        // stopped before storing its receipt lapses.
        let now = self.clock.now_ms();
        let claimed = self.store.conn.execute(
            "UPDATE messages SET open_claim_ms = ?2
             WHERE id = ?1 AND open_receipt IS NULL
               AND state IN ('awaiting_release', 'certified')
               AND (open_claim_ms IS NULL OR open_claim_ms < ?3 OR open_claim_ms > ?2)",
            params![id.0, now_i(now), now_i(now.saturating_sub(OPEN_CLAIM_MS))],
        )?;
        if claimed == 0 {
            return self.detail(id);
        }
        let receipt =
            match self
                .crypto
                .certified_open(&incoming, &delivery, &mut self.store.counter())
            {
                Ok(r) => r,
                Err(e) => {
                    // Only this connection's own claim.
                    self.store.conn.execute(
                        "UPDATE messages SET open_claim_ms = NULL
                         WHERE id = ?1 AND open_claim_ms = ?2",
                        params![id.0, now_i(now)],
                    )?;
                    return Err(e.into());
                }
            };
        // `open_receipt IS NULL` again: the claim already ensures it, and
        // a receipt once stored is never replaced.
        self.store.conn.execute(
            "UPDATE messages SET open_receipt = ?2, open_claim_ms = NULL, note = NULL,
                 state = CASE state WHEN 'certified' THEN 'opening' ELSE state END
             WHERE id = ?1 AND open_receipt IS NULL",
            params![id.0, receipt],
        )?;
        self.detail(id)
    }

    /// Makes the read receipts of shown messages that could not be made
    /// when they were shown. Returns how many were queued.
    fn retry_read_receipts(&mut self) -> Result<usize, Halt> {
        let ids: Vec<i64> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT id FROM messages WHERE folder = 'inbox' AND seen = 1
                 AND read_requested = 1 AND read_sent = 0 AND opened IS NOT NULL
                 AND delivery_receipt IS NOT NULL ORDER BY id",
            )?;
            stmt.query_map([], |r| r.get(0))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        let mut queued = 0;
        for id in ids {
            match self.queue_read_receipt(LocalId(id)) {
                Ok(()) => queued += 1,
                // Still waiting for the sender's keys.
                Err(ClientError::Crypto(_)) => {}
                Err(e) => return Err(Halt::Local(e)),
            }
        }
        Ok(queued)
    }

    // ----- Drafts -------------------------------------------------------

    /// Saves a draft (new or existing) and returns its id.
    pub fn save_draft(&mut self, draft: &Draft) -> Result<DraftId, ClientError> {
        let now = now_i(self.clock.now_ms());
        let reply = draft.in_reply_to.map(|o| o.0.to_vec());
        match draft.id {
            Some(id) => {
                let n = self.store.conn.execute(
                    "UPDATE drafts SET to_line = ?2, cc_line = ?3, bcc_line = ?4, subject = ?5,
                         body = ?6, in_reply_to = ?7, read_receipt = ?8, updated_ms = ?9,
                         attachments = ?10, certified_read = ?11
                     WHERE id = ?1",
                    params![
                        id.0,
                        draft.to,
                        draft.cc,
                        draft.bcc,
                        draft.subject,
                        draft.body,
                        reply,
                        draft.read_receipt,
                        now,
                        to_cbor(&draft.attachments),
                        draft.certified_read
                    ],
                )?;
                if n == 0 {
                    return Err(ClientError::NotFound);
                }
                Ok(id)
            }
            None => {
                self.store.conn.execute(
                    "INSERT INTO drafts (to_line, cc_line, bcc_line, subject, body, in_reply_to,
                         read_receipt, updated_ms, attachments, certified_read)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        draft.to,
                        draft.cc,
                        draft.bcc,
                        draft.subject,
                        draft.body,
                        reply,
                        draft.read_receipt,
                        now,
                        to_cbor(&draft.attachments),
                        draft.certified_read
                    ],
                )?;
                Ok(DraftId(self.store.conn.last_insert_rowid()))
            }
        }
    }

    /// All drafts, most recently edited first.
    pub fn drafts(&self) -> Result<Vec<Draft>, ClientError> {
        let mut stmt = self.store.conn.prepare(
            "SELECT id, to_line, cc_line, bcc_line, subject, body, in_reply_to, read_receipt,
                    updated_ms, attachments, certified_read
             FROM drafts ORDER BY updated_ms DESC, id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let reply: Option<Vec<u8>> = r.get(6)?;
            Ok((
                Draft {
                    id: Some(DraftId(r.get(0)?)),
                    to: r.get(1)?,
                    cc: r.get(2)?,
                    bcc: r.get(3)?,
                    subject: r.get(4)?,
                    body: r.get(5)?,
                    in_reply_to: reply
                        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .map(Oid),
                    read_receipt: r.get(7)?,
                    certified_read: r.get(10)?,
                    updated_ms: u64::try_from(r.get::<_, i64>(8)?).unwrap_or(0),
                    attachments: Vec::new(),
                },
                r.get::<_, Option<Vec<u8>>>(9)?,
            ))
        })?;
        rows.map(|row| {
            let (mut draft, files) = row?;
            if let Some(files) = files {
                draft.attachments = from_cbor(&files)?;
            }
            Ok(draft)
        })
        .collect()
    }

    pub fn delete_draft(&mut self, id: DraftId) -> Result<(), ClientError> {
        self.store
            .conn
            .execute("DELETE FROM drafts WHERE id = ?1", [id.0])?;
        Ok(())
    }

    // ----- Sending ------------------------------------------------------

    /// Checks a draft and turns it into a message to send.
    pub fn compose(&self, draft: &Draft) -> Result<Composed, ClientError> {
        let to = parse_address_list(&draft.to)?;
        let cc = parse_address_list(&draft.cc)?;
        let bcc = parse_address_list(&draft.bcc)?;
        if to.is_empty() && cc.is_empty() && bcc.is_empty() {
            return Err(ClientError::Invalid("add at least one recipient".into()));
        }
        if draft.subject.len() > self.params.subject_max_bytes {
            return Err(ClientError::Invalid(format!(
                "the subject is too long ({} bytes; the limit is {})",
                draft.subject.len(),
                self.params.subject_max_bytes
            )));
        }
        if draft.subject.contains(['\r', '\n']) {
            return Err(ClientError::Invalid("the subject must be one line".into()));
        }
        if draft.attachments.len() > self.params.max_attachments {
            return Err(ClientError::Invalid(format!(
                "too many attachments ({}; the limit is {}): put the files in one archive, or \
                 split the message",
                draft.attachments.len(),
                self.params.max_attachments
            )));
        }
        if let Some(a) = draft.attachments.iter().find(|a| a.name.trim().is_empty()) {
            return Err(ClientError::Invalid(format!(
                "an attachment of {} bytes has no name",
                a.data.len()
            )));
        }
        let size = draft.subject.len()
            + draft.body.len()
            + draft
                .attachments
                .iter()
                .map(|a| a.name.len() + a.data.len())
                .sum::<usize>();
        if size > self.params.max_message_bytes {
            return Err(ClientError::Invalid(format!(
                "the message is too large ({size} bytes; the limit is {})",
                self.params.max_message_bytes
            )));
        }
        Ok(Composed {
            from: self.address.clone(),
            to,
            cc,
            bcc,
            subject: draft.subject.clone(),
            body: draft.body.clone(),
            in_reply_to: draft.in_reply_to,
            read_receipt: draft.read_receipt,
            certified_read: draft.certified_read,
            created_ms: self.clock.now_ms(),
            attachments: draft
                .attachments
                .iter()
                .map(|a| Attachment {
                    name: a.name.trim().to_owned(),
                    mime: if a.mime.trim().is_empty() {
                        "application/octet-stream".to_owned()
                    } else {
                        a.mime.trim().to_owned()
                    },
                    data: a.data.clone(),
                })
                .collect(),
        })
    }

    /// Queues a draft for sending, offline if need be, and deletes the
    /// draft. If every recipient's keys are known it is sealed at once; it
    /// goes to the node with the next sync. Returns the message's local id.
    pub fn send(&mut self, draft: &Draft) -> Result<LocalId, ClientError> {
        let composed = self.compose(draft)?;
        let now = now_i(composed.created_ms);
        let tx = self.store.conn.transaction()?;
        // The files are kept once, in the message's attachment rows; the
        // outbox keeps the rest, which every list of sent mail reads.
        let headers = Composed {
            attachments: Vec::new(),
            ..composed.clone()
        };
        tx.execute(
            "INSERT INTO outbox (created_ms, state, composed, missing) VALUES (?1, 'awaiting_keys', ?2, ?3)",
            params![now, to_cbor(&headers), join_lines(&composed.all_recipients())],
        )?;
        let outbox_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO messages (folder, state, outbox_id, from_addr, to_addrs, cc_addrs,
                 subject, body, date_ms, seen, read_requested, signature)
             VALUES ('sent', 'outgoing', ?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
            params![
                outbox_id,
                composed.from,
                join_lines(&composed.to),
                join_lines(&composed.cc),
                composed.subject,
                composed.body,
                now,
                composed.read_receipt,
                to_cbor(&SignatureState::Verified),
            ],
        )?;
        let id = tx.last_insert_rowid();
        index_message(&tx, id)?;
        for (i, a) in composed.attachments.iter().enumerate() {
            tx.execute(
                "INSERT INTO attachments (message_id, idx, name, mime, size, data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, i as i64, a.name, a.mime, a.data.len() as i64, a.data],
            )?;
        }
        if let Some(draft_id) = draft.id {
            tx.execute("DELETE FROM drafts WHERE id = ?1", [draft_id.0])?;
        }
        tx.commit()?;
        // The message is queued: a failure to seal now is noted on it and
        // retried with the next sync, never reported as a failed send.
        if let Err(e) = self.try_seal(outbox_id) {
            self.store.conn.execute(
                "UPDATE outbox SET error = ?2 WHERE id = ?1",
                params![outbox_id, format!("not sealed yet: {e}")],
            )?;
        }
        Ok(LocalId(id))
    }

    /// Seals an outbox item if every recipient's keys are held. Returns
    /// whether it sealed.
    fn try_seal(&mut self, outbox_id: i64) -> Result<bool, ClientError> {
        let (state, composed): (String, Vec<u8>) = self.store.conn.query_row(
            "SELECT state, composed FROM outbox WHERE id = ?1",
            [outbox_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if state != "awaiting_keys" {
            return Ok(false);
        }
        let mut composed: Composed = from_cbor(&composed)?;
        composed.attachments = self.outgoing_files(outbox_id)?;
        let mut records = Vec::new();
        let mut missing = Vec::new();
        for addr in composed.all_recipients() {
            match self.directory_record(&addr)? {
                Some(r) => records.push(r),
                None => missing.push(addr),
            }
        }
        if !missing.is_empty() {
            self.store.conn.execute(
                "UPDATE outbox SET missing = ?2 WHERE id = ?1",
                params![outbox_id, join_lines(&missing)],
            )?;
            return Ok(false);
        }
        // New mail carries the newest certificate the node has accepted.
        self.crypto.send_with_cert(self.current_cert()?);
        let variants = match self
            .crypto
            .seal(&composed, &records, &mut self.store.counter())
        {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => {
                return Err(ClientError::Crypto(CryptoError(
                    "sealing produced nothing to send".into(),
                )));
            }
            // Kept waiting, not failed: a local fault (the key store, the
            // counter) may pass, and the next sync tries again.
            Err(e) => return Err(ClientError::Crypto(e)),
        };
        // The window and the sync pass hold two connections to this
        // database, and either may seal: claim the item in a write
        // transaction, so only one seal is ever kept. (The loser wastes a
        // device counter value, which §18.2 allows.)
        let tx = self
            .store
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let claimed = tx.execute(
            "UPDATE outbox SET state = 'sealed', missing = '', error = NULL
             WHERE id = ?1 AND state = 'awaiting_keys'",
            [outbox_id],
        )?;
        if claimed == 0 {
            return Ok(false);
        }
        // After status 9 on part of a message, the variants still waiting,
        // already sent or refused for good keep their recipients: only the
        // withdrawn ones are sealed again.
        let covered: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT recipients FROM submissions
                 WHERE outbox_id = ?1 AND state IN ('sealed', 'submitted', 'failed')",
            )?;
            let rows = stmt
                .query_map([outbox_id], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut covered = Vec::new();
            for bytes in rows {
                let recipients: Vec<(String, MailboxId)> = from_cbor(&bytes)?;
                covered.extend(recipients.into_iter().map(|(a, _)| a));
            }
            covered
        };
        let variants: Vec<SealedVariant> = variants
            .into_iter()
            .filter(|v| v.recipients.iter().any(|(a, _)| !covered.contains(a)))
            .collect();
        for v in &variants {
            // The records this variant's recipients were sealed with, kept
            // for its evidence (design §11.7, key 7).
            let mut keys = Vec::new();
            for r in records.iter().filter(|r| {
                v.recipients
                    .iter()
                    .any(|(a, _)| a.eq_ignore_ascii_case(&r.address))
            }) {
                let digest: [u8; 32] = Sha256::digest(&r.material).into();
                tx.execute(
                    "INSERT OR IGNORE INTO sealed_keys (digest, address, mailbox, material)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![digest.to_vec(), r.address, r.mailbox.0.to_vec(), r.material],
                )?;
                keys.push(digest.to_vec());
            }
            tx.execute(
                "INSERT INTO submissions (msg_id, outbox_id, recipients, submission, blobs, state,
                     homes, keys)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'sealed', ?6, ?7)",
                params![
                    id_blob(&v.msg_id),
                    outbox_id,
                    to_cbor(&v.recipients),
                    v.submission,
                    to_cbor(&v.blobs),
                    to_cbor(&v.homes),
                    to_cbor(&SealedKeys(keys))
                ],
            )?;
        }
        if let Some(first) = variants.first() {
            tx.execute(
                "UPDATE messages SET msg_id = COALESCE(msg_id, ?2) WHERE outbox_id = ?1",
                params![outbox_id, id_blob(&first.msg_id)],
            )?;
        } else {
            settle_outbox(&tx, outbox_id)?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// The files of the message this device is sending from `outbox_id`.
    fn outgoing_files(&self, outbox_id: i64) -> Result<Vec<Attachment>, ClientError> {
        let mut stmt = self.store.conn.prepare(
            "SELECT a.name, a.mime, a.data FROM attachments a
             JOIN messages m ON m.id = a.message_id
             WHERE m.outbox_id = ?1 AND m.folder = 'sent' AND a.long_body = 0
             ORDER BY a.idx",
        )?;
        let rows = stmt.query_map([outbox_id], |r| {
            Ok(Attachment {
                name: r.get(0)?,
                mime: r.get(1)?,
                data: r.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default(),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn directory_record(&self, address: &str) -> Result<Option<DirectoryRecord>, ClientError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .store
            .conn
            .query_row(
                "SELECT mailbox, material FROM directory WHERE address = ?1",
                [address],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(mailbox, material)| {
            let mailbox: [u8; 16] = mailbox
                .as_slice()
                .try_into()
                .map_err(|_| ClientError::Store("bad stored mailbox id".into()))?;
            Ok(DirectoryRecord {
                address: address.to_owned(),
                mailbox: MailboxId(mailbox),
                material,
            })
        })
        .transpose()
    }

    /// Stores directory records (from Lookup, or handed in by the app, for
    /// example from an invite or a contact card).
    pub fn add_directory_records(
        &mut self,
        records: &[DirectoryRecord],
    ) -> Result<(), ClientError> {
        let now = now_i(self.clock.now_ms());
        let tx = self.store.conn.transaction()?;
        for r in records {
            let address = normalize_address(&r.address)?;
            tx.execute(
                "INSERT INTO directory (address, mailbox, material, fetched_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (address) DO UPDATE SET mailbox = excluded.mailbox,
                     material = excluded.material, fetched_ms = excluded.fetched_ms",
                params![address, r.mailbox.0.to_vec(), r.material, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ----- Sync ---------------------------------------------------------

    /// One sync pass, if the retry wait has passed: resolves recipients'
    /// keys, uploads and submits the outbox, pulls the log, opens new mail
    /// and hands over queued receipts. Stops at the first sign the link is
    /// down and schedules the next try with growing, randomised waits.
    pub fn sync(&mut self) -> Result<SyncReport, ClientError> {
        if self.work_offline {
            return Ok(SyncReport::default());
        }
        if !self.backoff()?.due(self.clock.now_ms()) {
            return Ok(SyncReport::default());
        }
        self.sync_pass()
    }

    /// A sync pass now, ignoring the retry wait (the user asked).
    pub fn sync_now(&mut self) -> Result<SyncReport, ClientError> {
        if self.work_offline {
            return Ok(SyncReport::default());
        }
        self.sync_pass()
    }

    fn sync_pass(&mut self) -> Result<SyncReport, ClientError> {
        let mut report = SyncReport {
            attempted: true,
            ..SyncReport::default()
        };
        // Work that needs no link first: open mail the node already released
        // and seal what can be sealed.
        self.check_new_incoming()?;
        match self.exchange(&mut report) {
            Ok(()) => {
                let mut backoff = self.backoff()?;
                backoff.record_success();
                Store::meta_set(&self.store.conn, META_BACKOFF, &backoff)?;
                if !self.connectivity.is_online() {
                    self.connectivity = Connectivity::Online {
                        since_ms: self.clock.now_ms(),
                    };
                }
            }
            Err(Halt::Node(e)) => {
                let now = self.clock.now_ms();
                let retry_after = match &e {
                    NodeError::RetryAfter { ms, .. } => Some(*ms),
                    _ => None,
                };
                let mut backoff = self.backoff()?;
                backoff.record_failure(&self.params, self.rng.as_mut(), now, retry_after);
                Store::meta_set(&self.store.conn, META_BACKOFF, &backoff)?;
                let since_ms = match &self.connectivity {
                    Connectivity::Offline { since_ms, .. } if e.is_unreachable() => *since_ms,
                    _ => now,
                };
                if e.is_unreachable() {
                    // The next contact is a new session (design §11.4).
                    self.certs_published = false;
                }
                self.connectivity = if e.is_unreachable() {
                    Connectivity::Offline {
                        since_ms,
                        reason: e.to_string(),
                        next_try_ms: backoff.next_attempt_ms,
                    }
                } else {
                    Connectivity::Online { since_ms: now }
                };
                report.error = Some(e.to_string());
            }
            Err(Halt::Local(e)) => return Err(e),
        }
        Ok(report)
    }

    fn exchange(&mut self, report: &mut SyncReport) -> Result<(), Halt> {
        // Keys another connection to this mailbox renewed open grants here
        // too.
        self.crypto.add_own_certs(&self.own_certs()?);
        // Before any Release (design §11.4): the node seals new deliveries
        // to the newest certificate it holds.
        self.publish_certs()?;
        self.resolve_keys()?;
        report.submitted += self.submit_outbox()?;
        report.more = self.pull(&mut report.pulled)?;
        self.recheck_held_receipts()?;
        self.check_new_incoming()?;
        report.opened += self.release_pending()?;
        report.opened += self.open_pending()?;
        // New mail's files show whether they wait for an ask at once, even
        // if the link drops before this pass fetches anything.
        self.mark_waiting_files()?;
        self.retry_read_receipts()?;
        report.receipts_sent += self.send_receipts()?;
        self.fetch_attachments()?;
        self.ack()?;
        Ok(())
    }

    /// Looks up recipients whose keys are missing, then seals what it can.
    fn resolve_keys(&mut self) -> Result<(), Halt> {
        let waiting = self.outbox_ids("awaiting_keys")?;
        if waiting.is_empty() {
            return Ok(());
        }
        let mut missing: Vec<String> = Vec::new();
        for id in &waiting {
            let composed: Composed = {
                let bytes: Vec<u8> = self.store.conn.query_row(
                    "SELECT composed FROM outbox WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )?;
                from_cbor(&bytes)?
            };
            for addr in composed.all_recipients() {
                if !missing.contains(&addr) && self.directory_record(&addr)?.is_none() {
                    missing.push(addr);
                }
            }
        }
        if !missing.is_empty() {
            match self.node.lookup(&missing) {
                Ok(records) => {
                    let wanted: Vec<DirectoryRecord> = records
                        .into_iter()
                        .filter(|r| missing.contains(&r.address))
                        .collect();
                    self.add_directory_records(&wanted)?;
                    // An older refusal no longer explains the wait; sealing
                    // below notes what still does.
                    self.clear_outbox_errors()?;
                }
                // The link is down: the connection state says so.
                Err(e) if halts(&e) => {
                    self.clear_outbox_errors()?;
                    return Err(Halt::Node(e));
                }
                // Refused: the items keep waiting with a note, and the rest
                // of the pass (incoming mail above all) goes on.
                Err(e) => {
                    for id in &waiting {
                        self.store.conn.execute(
                            "UPDATE outbox SET error = ?2 WHERE id = ?1",
                            params![id, format!("could not look up recipients: {e}")],
                        )?;
                    }
                }
            }
        }
        for id in waiting {
            if let Err(e) = self.try_seal(id) {
                self.store.conn.execute(
                    "UPDATE outbox SET error = ?2 WHERE id = ?1",
                    params![id, format!("not sealed yet: {e}")],
                )?;
            }
        }
        Ok(())
    }

    fn clear_outbox_errors(&self) -> Result<(), ClientError> {
        self.store.conn.execute(
            "UPDATE outbox SET error = NULL WHERE state = 'awaiting_keys'",
            [],
        )?;
        Ok(())
    }

    fn outbox_ids(&self, state: &str) -> Result<Vec<i64>, ClientError> {
        let mut stmt = self
            .store
            .conn
            .prepare("SELECT id FROM outbox WHERE state = ?1 ORDER BY id")?;
        let rows = stmt.query_map([state], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Submits every sealed variant that is due, oldest first, byte for
    /// byte as sealed. Only a sign that the link is down stops the pass; a
    /// refusal that may pass puts that variant alone on its own growing
    /// wait, so one stuck message holds up neither the others nor incoming
    /// mail.
    fn submit_outbox(&mut self) -> Result<usize, Halt> {
        let now = now_i(self.clock.now_ms());
        // Ids first: each variant's sealed files are read only when its
        // turn comes, so a queue of large messages is never all in memory.
        let pending: Vec<(Vec<u8>, i64)> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT msg_id, outbox_id FROM submissions
                 WHERE state = 'sealed' AND next_ms <= ?1 ORDER BY outbox_id, rowid",
            )?;
            stmt.query_map([now], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        let mut done = 0;
        for (msg_id_bytes, outbox_id) in pending {
            let msg_id = blob_id(&msg_id_bytes)?;
            // The list was read before this loop: a status 9 on a sibling
            // variant (or the other connection) may have withdrawn this one.
            let still_sealed = self.store.conn.execute(
                "UPDATE submissions SET attempts = attempts + 1
                 WHERE msg_id = ?1 AND state = 'sealed'",
                [&msg_id_bytes],
            )?;
            if still_sealed == 0 {
                continue;
            }
            let (submission, blobs): (Vec<u8>, Vec<u8>) = self.store.conn.query_row(
                "SELECT submission, blobs FROM submissions WHERE msg_id = ?1",
                [&msg_id_bytes],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let blobs: Vec<SealedBlob> = from_cbor(&blobs)?;
            // Status 13 on an upload: the mailbox's unsent uploads are at
            // the server's quota (§11.6 item 8). It passes as other
            // messages go out or the server collects what was left unsent,
            // so it only waits, unlike a 13 on the Submit itself.
            let result = match blobs.iter().try_for_each(|b| self.node.put_blob(b)) {
                Err(NodeError::Status { code: 13, .. }) => {
                    self.defer_submission(
                        &msg_id_bytes,
                        "your server's space for files not sent yet is full; trying again later",
                    )?;
                    continue;
                }
                r => r.and_then(|()| self.node.submit(&submission)),
            };
            match result {
                Ok(receipt) => match self.crypto.verify_statement(&receipt, None, &NoStatements) {
                    Ok(info) if info.msg_id == msg_id && info.kind == StatementKind::Submission => {
                        let tx = self.store.conn.transaction()?;
                        insert_receipt(&tx, &info, &receipt, None)?;
                        mark_submitted(&tx, &msg_id_bytes, outbox_id, &receipt)?;
                        tx.commit()?;
                        done += 1;
                    }
                    // A receipt that does not verify proves nothing: keep the
                    // item sealed and try it again later. If the node did
                    // file it, its log says so and settles it.
                    Ok(_) | Err(_) => {
                        self.defer_submission(&msg_id_bytes, "the server's receipt did not verify")?
                    }
                },
                // The link is down: the connection state says so, and an
                // older refusal no longer explains the wait.
                Err(e) if halts(&e) => {
                    self.clear_submit_error(&msg_id_bytes)?;
                    return Err(Halt::Node(e));
                }
                Err(NodeError::StaleKeys { records }) => {
                    self.add_directory_records(&records)?;
                    self.reseal(outbox_id, &msg_id_bytes)?;
                    if let Err(e) = self.try_seal(outbox_id) {
                        self.store.conn.execute(
                            "UPDATE outbox SET error = ?2 WHERE id = ?1",
                            params![outbox_id, format!("not sealed yet: {e}")],
                        )?;
                    }
                }
                // Status 12: the node already holds this submission (§8.5),
                // say after a lost reply. Stop resending; its receipt comes
                // through the log.
                Err(NodeError::Status { code: 12, .. }) => {
                    let tx = self.store.conn.transaction()?;
                    mark_submitted(&tx, &msg_id_bytes, outbox_id, &[])?;
                    tx.commit()?;
                    done += 1;
                }
                Err(NodeError::Status { code, detail }) if permanent_submit_status(code) => {
                    let why = format!("refused by your server (status {code}): {detail}");
                    let tx = self.store.conn.transaction()?;
                    tx.execute(
                        "UPDATE submissions SET state = 'failed', last_error = ?2 WHERE msg_id = ?1",
                        params![msg_id_bytes, why],
                    )?;
                    // Other variants (Bcc recipients) still go out.
                    settle_outbox(&tx, outbox_id)?;
                    tx.commit()?;
                }
                Err(e) => self.defer_submission(&msg_id_bytes, &e.to_string())?,
            }
        }
        Ok(done)
    }

    /// Puts one variant on its own retry wait (§8.7) and notes why.
    fn defer_submission(&mut self, msg_id: &[u8], why: &str) -> Result<(), ClientError> {
        let Some(failures): Option<u32> = self
            .store
            .conn
            .query_row(
                "SELECT failures FROM submissions WHERE msg_id = ?1",
                [msg_id],
                |r| r.get(0),
            )
            .optional()?
        else {
            return Ok(());
        };
        let mut backoff = Backoff {
            failures,
            next_attempt_ms: 0,
        };
        backoff.record_failure(&self.params, self.rng.as_mut(), self.clock.now_ms(), None);
        self.store.conn.execute(
            "UPDATE submissions SET failures = ?2, next_ms = ?3, last_error = ?4 WHERE msg_id = ?1",
            params![
                msg_id,
                backoff.failures,
                now_i(backoff.next_attempt_ms),
                why
            ],
        )?;
        Ok(())
    }

    /// Status 9 (stale key): a recipient's keys changed after sealing.
    /// The refused variant and the variants never tried are withdrawn and
    /// the item goes back to waiting for keys, so the next pass seals them
    /// again to the current keys. A variant tried before keeps its content
    /// id and is resent byte for byte, since the node may already hold it
    /// (a lost reply); if its keys changed too, it gets its own status 9.
    /// Variants that went out are not sent again (see `try_seal`).
    fn reseal(&mut self, outbox_id: i64, refused: &[u8]) -> Result<(), ClientError> {
        let tx = self
            .store
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            // Only the refused variant and variants never sent: one sent
            // before may already be held by the node (a lost reply, or a
            // resend answered 12), so it keeps its content id.
            "DELETE FROM submissions WHERE outbox_id = ?1 AND state = 'sealed'
                 AND (msg_id = ?2 OR attempts = 0)",
            params![outbox_id, refused],
        )?;
        let gone_out: i64 = tx.query_row(
            "SELECT count(*) FROM submissions WHERE outbox_id = ?1",
            [outbox_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "UPDATE outbox SET state = 'awaiting_keys', error = ?2 WHERE id = ?1",
            params![outbox_id, "a recipient's keys changed; sealing again"],
        )?;
        if gone_out == 0 {
            tx.execute(
                "UPDATE messages SET msg_id = NULL WHERE outbox_id = ?1",
                [outbox_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn clear_submit_error(&self, msg_id: &[u8]) -> Result<(), ClientError> {
        self.store.conn.execute(
            "UPDATE submissions SET last_error = NULL WHERE msg_id = ?1",
            [msg_id],
        )?;
        Ok(())
    }

    /// Checks again the receipts that wait for something this device did
    /// not have, their signer's record or a statement they name (design
    /// v1.4 row 38): all of them when the directory changed since the last
    /// check, else those of the messages a receipt counted for. A receipt
    /// counted here may settle another of its message that names it, so it
    /// goes round, over those messages, until nothing more counts. Returns
    /// how many now count.
    fn recheck_held_receipts(&mut self) -> Result<usize, ClientError> {
        let generation = self.crypto.directory_generation();
        // `None`: every message's.
        let mut due = if self.checked_generation == Some(generation) {
            if self.recheck_due.is_empty() {
                return Ok(0);
            }
            Some(std::mem::take(&mut self.recheck_due))
        } else {
            None
        };
        type Held = (
            Vec<u8>,
            i64,
            i64,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<String>,
        );
        const HELD: &str = "SELECT log_epoch, seq, kind, body, stamp, msg_id, note FROM raw_entries
             WHERE waits = 1 AND kind IN (2, 3)";
        let row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Held> {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        };
        let mut total = 0;
        loop {
            // Read and rewritten in one transaction, so that another
            // connection's check cannot bring back a row this one counted.
            let tx = self.store.conn.transaction()?;
            let mut held: Vec<Held> = match &due {
                None => tx
                    .prepare(&format!("{HELD} ORDER BY log_epoch, seq"))?
                    .query_map([], row)?
                    .collect::<Result<_, _>>()?,
                Some(msg_ids) => {
                    let mut stmt = tx.prepare(&format!("{HELD} AND msg_id = ?1"))?;
                    let mut held = Vec::new();
                    for m in msg_ids {
                        for h in stmt.query_map([m.as_slice()], row)? {
                            held.push(h?);
                        }
                    }
                    held.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
                    held
                }
            };
            let mut counted = 0;
            let mut counted_for = BTreeSet::new();
            for (epoch, seq, kind, body, stamp, msg_id, note) in held.drain(..) {
                let msg_id = msg_id
                    .and_then(|m| <[u8; 32]>::try_from(m.as_slice()).ok())
                    .map(MessageId);
                let result = match (kind, msg_id, &stamp) {
                    (2, _, _) => {
                        self.crypto
                            .verify_statement(&body, stamp.as_deref(), &TxStatements(&tx))
                    }
                    (3, Some(msg_id), Some(stamp)) => self
                        .crypto
                        .open_capsule(&msg_id, &body, stamp, &TxStatements(&tx))
                        .map_err(|mut not| {
                            not.msg_id = Some(msg_id);
                            not
                        }),
                    // A capsule kept without its message id or Stamp cannot
                    // be opened again.
                    _ => Err(NotCounted::refused(
                        "kept without what it needs to be checked",
                    )),
                };
                match result {
                    Ok(info) => {
                        if kind == 2 {
                            count_statement(&tx, &info, &body, stamp.as_deref())?;
                        } else {
                            insert_receipt(&tx, &info, &body, stamp.as_deref())?;
                        }
                        tx.execute(
                            "DELETE FROM raw_entries WHERE log_epoch = ?1 AND seq = ?2",
                            params![epoch, seq],
                        )?;
                        counted += 1;
                        counted_for.insert(info.msg_id.0);
                    }
                    // Still waiting, for the same reason: nothing to write.
                    Err(not) if not.waits && note.as_deref() == Some(not.why.as_str()) => {}
                    Err(not) => {
                        hold_receipt(&tx, (&epoch, seq), kind, &body, stamp.as_deref(), &not)?;
                    }
                }
            }
            tx.commit()?;
            total += counted;
            if counted == 0 {
                break;
            }
            due = Some(counted_for);
        }
        self.recheck_due.clear();
        self.checked_generation = Some(generation);
        Ok(total)
    }

    /// Why the receipts kept for `msg_id` do not count, as lines for the
    /// user, each with the recipient it was settled to, if any (design v1.4
    /// row 38). One not settled to a recipient says only that it names
    /// this message: what it claims to be is unchecked.
    fn not_counted(&self, msg_id: &[u8]) -> Result<Vec<NotCountedLine>, ClientError> {
        type Row = (
            Option<String>,
            Option<i64>,
            Option<Vec<u8>>,
            bool,
            Option<String>,
            Option<Vec<u8>>,
        );
        let rows: Vec<Row> = self
            .store
            .conn
            .prepare(
                "SELECT claim, claim_code, mailbox, waits, note, home FROM raw_entries
                 WHERE msg_id = ?1 AND kind IN (2, 3) ORDER BY log_epoch, seq",
            )?
            .query_map([msg_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })?
            .collect::<Result<_, _>>()?;
        Ok(rows
            .into_iter()
            .map(|(claim, code, mailbox, waits, note, home)| {
                let mailbox = mailbox
                    .and_then(|m| <[u8; 16]>::try_from(m.as_slice()).ok())
                    .map(MailboxId);
                let home = home.and_then(|h| <[u8; 32]>::try_from(h.as_slice()).ok());
                let what = match claim
                    .as_deref()
                    .and_then(|c| statement_kind_from_tag(c, code))
                {
                    _ if mailbox.is_none() || home.is_none() => "A receipt naming this message",
                    Some(StatementKind::Delivery) => "A delivery receipt",
                    Some(StatementKind::Read) => "A read receipt",
                    Some(StatementKind::CertifiedOpen) => "A certified read receipt",
                    Some(StatementKind::Rejected { .. }) => "A refusal receipt",
                    Some(StatementKind::Declined) => "A declined certified read",
                    Some(_) => "A server's receipt",
                    None => "A receipt",
                };
                let line = format!(
                    "{what} {}: {}",
                    if waits {
                        "does not count yet"
                    } else {
                        "does not count"
                    },
                    note.unwrap_or_default()
                );
                NotCountedLine {
                    mailbox,
                    home,
                    line,
                }
            })
            .collect())
    }

    /// Pulls the log from the cursor, a page at a time. Each page and the
    /// cursor after it commit together, so a cut loses nothing and repeats
    /// nothing.
    fn pull(&mut self, applied: &mut usize) -> Result<bool, Halt> {
        let mut resynced = false;
        for _ in 0..self.params.pull_pages_per_pass {
            let state: Option<SyncState> = self.store.meta_get(META_SYNC)?;
            let request = PullRequest {
                state,
                max_bytes: self.params.pull_max_bytes,
                max_items: self.params.pull_max_items,
            };
            let page = match self.node.pull(&request) {
                Ok(page) => page,
                Err(NodeError::CursorExpired) if !resynced => {
                    // §12.2: start again from what the node still holds.
                    // Every entry applies idempotently, so mail already here
                    // stays and nothing is doubled.
                    resynced = true;
                    Store::meta_delete(&self.store.conn, META_SYNC)?;
                    Store::meta_delete(&self.store.conn, META_ACKED)?;
                    continue;
                }
                Err(e) => return Err(Halt::Node(e)),
            };
            check_page(state.as_ref(), &page.entries, &page.state)?;
            let tx = self.store.conn.transaction()?;
            for entry in &page.entries {
                if let Some(msg_id) =
                    apply_entry(&tx, self.crypto.as_ref(), page.state.log_epoch, entry)?
                {
                    self.recheck_due.insert(msg_id.0);
                }
            }
            Store::meta_set(&tx, META_SYNC, &page.state)?;
            tx.commit()?;
            *applied += page.entries.len();
            if !page.more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Runs the device checks on newly filed mail and signs a
    /// DeliveryReceipt for each message that passes (§11.4).
    fn check_new_incoming(&mut self) -> Result<(), ClientError> {
        let new: Vec<(i64, Vec<u8>)> = {
            let mut stmt = self
                .store
                .conn
                .prepare("SELECT id, incoming FROM messages WHERE state = 'new' ORDER BY id")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (id, incoming) in new {
            let incoming: IncomingMail = from_cbor(&incoming)?;
            // Certified mail too (design §11.5): its DeliveryReceipt and K2
            // come as for any mail; only K3 waits for the user.
            match self
                .crypto
                .check_incoming(&incoming, &mut self.store.counter())
            {
                Ok(delivery_receipt) => {
                    self.store.conn.execute(
                        "UPDATE messages SET state = 'awaiting_release', delivery_receipt = ?2
                         WHERE id = ?1",
                        params![id, delivery_receipt],
                    )?;
                }
                Err(IncomingError::Rejected(rejection)) => {
                    self.reject(id, &incoming.msg_id, &rejection)?
                }
                Err(IncomingError::Local(e)) => self.note_local(id, &e)?,
            }
        }
        Ok(())
    }

    /// A local failure (say, the device counter could not be saved) is not
    /// the sender's fault: no receipt goes out, and the message keeps its
    /// state so the next pass tries again.
    fn note_local(&mut self, id: i64, error: &CryptoError) -> Result<(), ClientError> {
        self.store.conn.execute(
            "UPDATE messages SET note = ?2 WHERE id = ?1",
            params![
                id,
                format!("could not be checked on this device yet: {error}")
            ],
        )?;
        Ok(())
    }

    fn reject(
        &mut self,
        id: i64,
        msg_id: &MessageId,
        rejection: &crate::crypto::Rejection,
    ) -> Result<(), ClientError> {
        let receipt = OutgoingReceipt {
            msg_id: *msg_id,
            capsule: None,
            clear: Some(rejection.receipt.clone()),
        };
        let now = now_i(self.clock.now_ms());
        let tx = self.store.conn.transaction()?;
        // Shown as unverified, with the reason (§11.4 step 7): from the
        // sender its certificates prove, when they do, and otherwise from
        // nobody, never from the Message's `from` text.
        tx.execute(
            "UPDATE messages SET state = 'rejected', note = ?2, signature = ?3,
             from_addr = COALESCE(?4, from_addr) WHERE id = ?1",
            params![
                id,
                rejection_note(rejection),
                to_cbor(&SignatureState::Invalid(rejection.detail.clone())),
                rejection.sender
            ],
        )?;
        tx.execute(
            "INSERT INTO send_queue (msg_id, receipt, created_ms) VALUES (?1, ?2, ?3)",
            params![id_blob(msg_id), to_cbor(&receipt), now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Hands DeliveryReceipts to the node, opens what it releases.
    fn release_pending(&mut self) -> Result<usize, Halt> {
        let pending: Vec<ReleasePending> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT id, incoming, delivery_receipt FROM messages
                 WHERE state = 'awaiting_release' ORDER BY id",
            )?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        let mut opened = 0;
        for batch in pending.chunks(RELEASE_BATCH) {
            let receipts: Vec<Vec<u8>> = batch.iter().map(|(_, _, dr)| dr.clone()).collect();
            // When each DeliveryReceipt's first Release went out, stored
            // before it goes (design §11.4): a repeat after a lost answer
            // keeps the first time.
            let now = now_i(self.clock.now_ms());
            {
                let tx = self.store.conn.transaction()?;
                for (id, _, _) in batch {
                    tx.execute(
                        "UPDATE messages SET first_release_ms = ?2
                         WHERE id = ?1 AND first_release_ms IS NULL",
                        params![id, now],
                    )?;
                }
                tx.commit()?;
            }
            let outcomes = self.node.release(&receipts)?;
            for (id, incoming, delivery) in batch {
                let incoming: IncomingMail = from_cbor(incoming)?;
                let Some(outcome) = outcomes.iter().find(|o| o.msg_id == incoming.msg_id) else {
                    continue;
                };
                match &outcome.result {
                    Ok(grant) if incoming.k3_required => {
                        self.hold_certified(*id, &incoming, grant, delivery)?;
                    }
                    Ok(grant) => {
                        match self.crypto.open_incoming(
                            &incoming,
                            grant,
                            delivery,
                            &mut self.store.counter(),
                        ) {
                            Ok(message) => {
                                let older = match self.crypto.grant_cert(grant) {
                                    Some(g) => {
                                        let first: Option<i64> = self.store.conn.query_row(
                                            "SELECT first_release_ms FROM messages WHERE id = ?1",
                                            [id],
                                            |r| r.get(0),
                                        )?;
                                        self.used_older_key(first.map(|t| t as u64), &g)?
                                    }
                                    None => false,
                                };
                                let tx = self.store.conn.transaction()?;
                                store_opened(&tx, *id, &message)?;
                                if older {
                                    tx.execute(
                                        "UPDATE messages SET note = ?2 WHERE id = ?1",
                                        params![id, OLDER_KEY_NOTICE],
                                    )?;
                                }
                                tx.commit()?;
                                opened += 1;
                            }
                            Err(IncomingError::Rejected(rejection)) => {
                                self.reject(*id, &incoming.msg_id, &rejection)?
                            }
                            Err(IncomingError::Local(e)) => self.note_local(*id, &e)?,
                        }
                    }
                    Err(code) => {
                        // 8: the stored DeliveryReceipt does not decode or
                        // does not match what the node filed; the same bytes
                        // go every time, so a retry cannot succeed.
                        let permanent = matches!(code, 5 | 6 | 8 | 17 | 18 | 21);
                        let note = format!("your server could not release its key (status {code})");
                        self.store.conn.execute(
                            "UPDATE messages SET note = ?2,
                                 state = CASE WHEN ?3 THEN 'unavailable' ELSE state END
                             WHERE id = ?1",
                            params![id, note, permanent],
                        )?;
                    }
                }
            }
        }
        Ok(opened)
    }

    /// Marks, by the link as it stands now, which received files wait for
    /// the user's ask (design §14.1): none on a fast link; on a constrained
    /// one those over `eager_file_max_bytes`; on a severe one all. A
    /// message's long body (its first, §11.6 item 7) never waits unless it
    /// is over `eager_body_max_bytes`. A file counts as large as the most
    /// it can take over the link, its chunks at their stated size, and not
    /// smaller than the sender says: a sender cannot make a large file look
    /// small. An ask holds on any link. Only rows whose mark changes are
    /// written.
    fn mark_waiting_files(&self) -> Result<(), ClientError> {
        let file_max: Option<i64> = match self.node.link_speed() {
            LinkSpeed::Fast => None,
            LinkSpeed::Constrained => {
                Some(i64::try_from(self.params.eager_file_max_bytes).unwrap_or(i64::MAX))
            }
            LinkSpeed::Severe => Some(-1),
        };
        let body_max = i64::try_from(self.params.eager_body_max_bytes).unwrap_or(i64::MAX);
        let waits = "(?1 IS NOT NULL AND asked = 0
             AND max(size, count * chunk_size) > CASE
                 WHEN long_body = 1 AND idx = (SELECT min(b.idx) FROM attachments b
                     WHERE b.message_id = attachments.message_id AND b.long_body = 1)
                 THEN ?2 ELSE ?1 END)";
        self.store.conn.execute(
            &format!(
                "UPDATE attachments SET on_request = {waits}
                 WHERE data IS NULL AND failed = 0 AND on_request IS NOT {waits}"
            ),
            params![file_max, body_max],
        )?;
        Ok(())
    }

    /// Fetches the chunks of received files and long bodies from the home
    /// node, resuming at byte offsets after a cut (§11.6 items 5 and 6),
    /// and opens each once it is whole. Files the user asked for go first
    /// (§14.2), then long bodies. On a slow link only those come that do
    /// not wait for an ask ([`Self::mark_waiting_files`]). A refusal that
    /// may pass is noted on the file and tried again with the next sync;
    /// only a sign that the link is down stops the pass.
    fn fetch_attachments(&mut self) -> Result<(), Halt> {
        self.mark_waiting_files()?;
        type Row = (i64, i64, Vec<u8>, i64, i64, Option<Vec<u8>>, Vec<u8>, bool);
        let rows: Vec<Row> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT message_id, idx, root, count, chunk_size, manifest, reference, long_body
                 FROM attachments
                 WHERE data IS NULL AND failed = 0 AND root IS NOT NULL AND reference IS NOT NULL
                   AND on_request = 0
                 ORDER BY asked DESC, long_body DESC, message_id, idx",
            )?;
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?
            .collect::<Result<_, _>>()
            .map_err(ClientError::from)?
        };
        for (message_id, idx, root, count, chunk_size, manifest, reference, long_body) in rows {
            let file = FetchFile {
                message_id,
                idx,
                root: <[u8; 32]>::try_from(root.as_slice()).unwrap_or([0; 32]),
                count: u64::try_from(count).unwrap_or(0),
                chunk_size: u64::try_from(chunk_size).unwrap_or(0),
                long_body,
            };
            match self.fetch_file(&file, manifest, &reference) {
                Ok(()) => {}
                // The link dropped: the connection state says so, and an
                // older note no longer explains the wait.
                Err(Halt::Node(e)) if halts(&e) => {
                    self.store.conn.execute(
                        "UPDATE attachments SET note = NULL WHERE message_id = ?1 AND idx = ?2",
                        params![file.message_id, file.idx],
                    )?;
                    return Err(Halt::Node(e));
                }
                Err(Halt::Node(e)) => {
                    let why = match &e {
                        NodeError::Status { code: 5, .. } => {
                            "your server does not hold it yet (status 5)".to_owned()
                        }
                        e => e.to_string(),
                    };
                    self.note_file(&file, &why)?;
                }
                Err(Halt::Local(e)) => return Err(Halt::Local(e)),
            }
        }
        Ok(())
    }

    fn note_file(&self, f: &FetchFile, why: &str) -> Result<(), ClientError> {
        self.store.conn.execute(
            "UPDATE attachments SET note = ?3 WHERE message_id = ?1 AND idx = ?2",
            params![f.message_id, f.idx, why],
        )?;
        Ok(())
    }

    /// A file that cannot be fetched or opened, ever: its chunks go.
    fn fail_file(&self, f: &FetchFile, why: &str) -> Result<(), ClientError> {
        let tx = self.store.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE attachments SET failed = 1, note = ?3 WHERE message_id = ?1 AND idx = ?2",
            params![f.message_id, f.idx, why],
        )?;
        drop_chunks(&tx, &f.root)?;
        tx.commit()?;
        Ok(())
    }

    fn fetch_file(
        &mut self,
        f: &FetchFile,
        manifest: Option<Vec<u8>>,
        reference: &[u8],
    ) -> Result<(), Halt> {
        // The sender signed these; a forged pair would have every piece
        // dropped for ever, so it fails the file at once.
        let max_bytes = self.params.max_message_bytes as u64;
        if !f.chunk_size.is_power_of_two()
            || !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&f.chunk_size)
            || f.count == 0
            || f.count > max_bytes / f.chunk_size + 1
        {
            self.fail_file(f, "its chunking is out of range")?;
            return Ok(());
        }
        // The manifest, page by page, checked against the root the sender
        // signed before any chunk is kept.
        let ids: Vec<[u8; 32]> = match manifest {
            Some(m) => m
                .chunks_exact(32)
                .map(|c| <[u8; 32]>::try_from(c).unwrap_or([0; 32]))
                .collect(),
            None => {
                let mut ids: Vec<[u8; 32]> = Vec::new();
                while (ids.len() as u64) < f.count {
                    let page = self.node.manifest_page(&f.root, ids.len() as u64)?;
                    // The list comes from the server, not the sender: it
                    // is checked against the signed root below, and one
                    // that does not match is not kept, and asked for again.
                    if page.ids.is_empty() {
                        self.note_file(f, "your server sent no more of its chunk list")?;
                        return Ok(());
                    }
                    let room = (f.count as usize).saturating_sub(ids.len());
                    ids.extend(page.ids.into_iter().take(room));
                }
                if merkle_root(&ids) != f.root {
                    self.note_file(
                        f,
                        "your server's list of its chunks does not match what the sender signed",
                    )?;
                    return Ok(());
                }
                self.store.conn.execute(
                    "UPDATE attachments SET manifest = ?3 WHERE message_id = ?1 AND idx = ?2",
                    params![f.message_id, f.idx, ids.concat()],
                )?;
                ids
            }
        };
        if ids.len() as u64 != f.count {
            self.fail_file(f, "its stored chunk list is damaged")?;
            return Ok(());
        }
        loop {
            let missing = missing_chunks(&self.store.conn, &f.root, f.count)?;
            if missing.is_empty() {
                break;
            }
            let want: Vec<(u64, u64)> = missing.into_iter().take(FETCH_BATCH).collect();
            let before = held_bytes(&self.store.conn, &f.root)?;
            let conn = &self.store.conn;
            let mut local: Option<ClientError> = None;
            let mut too_long = false;
            let result = self
                .node
                .get_chunks(&f.root, &want, &mut |piece: ChunkPiece| match store_piece(
                    conn, f, &ids, &piece,
                ) {
                    Ok(Stored::GoOn) => true,
                    Ok(Stored::TooLong) => {
                        too_long = true;
                        false
                    }
                    Err(e) => {
                        local = Some(e);
                        false
                    }
                });
            if let Some(e) = local {
                return Err(Halt::Local(e));
            }
            // A chunk longer than the sender signed (§14.1's size rule
            // trusts that figure) can never be whole here: fetching it
            // again would only spend the link once more on every pass.
            if too_long {
                self.fail_file(f, "its pieces are larger than the sender said")?;
                return Ok(());
            }
            result?;
            // Bytes kept, net of chunks thrown away for a bad id: a server
            // that sends nothing new, or the same wrong bytes again, ends
            // the pass rather than looping in it.
            if held_bytes(&self.store.conn, &f.root)? <= before {
                // Unfinished chunks start over next time, in case what is
                // held of them can never be completed.
                self.store.conn.execute(
                    "DELETE FROM blob_chunks WHERE root = ?1 AND complete = 0",
                    [f.root.to_vec()],
                )?;
                self.note_file(
                    f,
                    "your server sent nothing new that checks; trying again later",
                )?;
                return Ok(());
            }
        }
        let chunks: Vec<Vec<u8>> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT data FROM blob_chunks WHERE root = ?1 AND complete = 1 ORDER BY idx",
            )?;
            stmt.query_map([f.root.to_vec()], |r| r.get(0))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        match self.crypto.open_attachment(reference, &chunks) {
            Ok(data) => {
                let tx = self.store.conn.unchecked_transaction()?;
                if f.long_body {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    tx.execute(
                        "UPDATE messages SET body = ?2 WHERE id = ?1",
                        params![f.message_id, text],
                    )?;
                    tx.execute(
                        "UPDATE attachments SET data = x'', note = NULL
                         WHERE message_id = ?1 AND idx = ?2",
                        params![f.message_id, f.idx],
                    )?;
                    index_message(&tx, f.message_id)?;
                } else {
                    tx.execute(
                        "UPDATE attachments SET data = ?3, note = NULL
                         WHERE message_id = ?1 AND idx = ?2",
                        params![f.message_id, f.idx, data],
                    )?;
                }
                drop_chunks(&tx, &f.root)?;
                tx.commit()?;
            }
            Err(e) => self.fail_file(f, &format!("it does not open: {e}"))?,
        }
        Ok(())
    }

    /// Keeps the checked K2 grant of a certified message (design §11.5),
    /// with the certificate it was sealed to, until the user opens it; if
    /// the user already did, the open goes on at once.
    fn hold_certified(
        &mut self,
        id: i64,
        incoming: &IncomingMail,
        grant: &[u8],
        delivery: &[u8],
    ) -> Result<(), ClientError> {
        match self
            .crypto
            .check_certified(incoming, grant, delivery, &mut self.store.counter())
        {
            Ok(()) => {
                let cert = self.crypto.grant_cert(grant).map(|g| g.cert.0.to_vec());
                self.store.conn.execute(
                    "UPDATE messages SET k2_grant = ?2, k2_cert = ?3, note = NULL,
                         state = CASE WHEN open_receipt IS NULL THEN 'certified' ELSE 'opening' END
                     WHERE id = ?1 AND state = 'awaiting_release'",
                    params![id, grant, cert],
                )?;
                Ok(())
            }
            Err(IncomingError::Rejected(rejection)) => {
                self.reject(id, &incoming.msg_id, &rejection)
            }
            Err(IncomingError::Local(e)) => self.note_local(id, &e),
        }
    }

    /// Finishes the certified opens the user made (design §11.5 step 2):
    /// hands each stored status-2 receipt to the node (OpenRelease, op 25)
    /// until a K3 grant comes, stores the grant, and opens the message. A
    /// link that is down leaves each where it is, receipt and all, for the
    /// next pass; nothing is signed here.
    fn open_pending(&mut self) -> Result<usize, Halt> {
        type Opening = (
            i64,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<i64>,
        );
        let pending: Vec<Opening> = {
            let mut stmt = self.store.conn.prepare(
                "SELECT id, incoming, delivery_receipt, k2_grant, open_receipt, k3_grant,
                        first_release_ms
                 FROM messages
                 WHERE state = 'opening' AND open_receipt IS NOT NULL AND k2_grant IS NOT NULL
                   AND delivery_receipt IS NOT NULL
                 ORDER BY id",
            )?;
            stmt.query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<Result<_, _>>()
            .map_err(ClientError::from)?
        };
        let mut opened = 0;
        for (id, incoming, delivery, k2, receipt, k3, first_release) in pending {
            let incoming: IncomingMail = from_cbor(&incoming)?;
            let k3 = match k3 {
                Some(g) => g,
                None => match self.node.open_release(&receipt) {
                    Ok(g) => {
                        // Kept before it is used: a failure below needs no
                        // second call.
                        self.store.conn.execute(
                            "UPDATE messages SET k3_grant = ?2 WHERE id = ?1",
                            params![id, g],
                        )?;
                        g
                    }
                    Err(e) if halts(&e) => return Err(Halt::Node(e)),
                    Err(e) => {
                        let (permanent, note) = match &e {
                            NodeError::Status { code, .. } => (
                                permanent_open_status(*code),
                                format!("your server could not release its key (status {code})"),
                            ),
                            other => (
                                false,
                                format!("your server could not release its key: {other}"),
                            ),
                        };
                        self.store.conn.execute(
                            "UPDATE messages SET note = ?2,
                                 state = CASE WHEN ?3 THEN 'unavailable' ELSE state END
                             WHERE id = ?1",
                            params![id, note, permanent],
                        )?;
                        continue;
                    }
                },
            };
            match self.crypto.open_certified(
                &incoming,
                &k2,
                &receipt,
                &k3,
                &delivery,
                &mut self.store.counter(),
            ) {
                Ok(message) => {
                    let older = match self.crypto.grant_cert(&k2) {
                        Some(g) => self.used_older_key(first_release.map(|t| t as u64), &g)?,
                        None => false,
                    };
                    let tx = self.store.conn.transaction()?;
                    store_opened(&tx, id, &message)?;
                    if older {
                        tx.execute(
                            "UPDATE messages SET note = ?2 WHERE id = ?1",
                            params![id, OLDER_KEY_NOTICE],
                        )?;
                    }
                    tx.commit()?;
                    opened += 1;
                }
                Err(IncomingError::Rejected(rejection)) => {
                    self.reject(id, &incoming.msg_id, &rejection)?
                }
                Err(IncomingError::Local(e)) => self.note_local(id, &e)?,
            }
        }
        Ok(opened)
    }

    /// Hands queued receipts to the node (SendReceipt, op 26).
    fn send_receipts(&mut self) -> Result<usize, Halt> {
        let queued: Vec<(i64, Vec<u8>)> = {
            let mut stmt = self
                .store
                .conn
                .prepare("SELECT id, receipt FROM send_queue ORDER BY id")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()
                .map_err(ClientError::from)?
        };
        let mut sent = 0;
        for (id, receipt) in queued {
            let receipt: OutgoingReceipt = from_cbor(&receipt)?;
            match self.node.send_receipt(&receipt) {
                // Status 12: the node already holds it.
                Ok(_) | Err(NodeError::Status { code: 12, .. }) => {
                    self.store
                        .conn
                        .execute("DELETE FROM send_queue WHERE id = ?1", [id])?;
                    sent += 1;
                }
                Err(NodeError::Status { code, detail }) if permanent_submit_status(code) => {
                    // A refusal that will not change on retry: keep a note
                    // for diagnosis, give it three tries, then drop it.
                    self.store.conn.execute(
                        "UPDATE send_queue SET attempts = attempts + 1, last_error = ?2 WHERE id = ?1",
                        params![id, format!("status {code}: {detail}")],
                    )?;
                    self.store.conn.execute(
                        "DELETE FROM send_queue WHERE id = ?1 AND attempts >= 3",
                        [id],
                    )?;
                }
                Err(e) if halts(&e) => return Err(Halt::Node(e)),
                // Kept for the next pass.
                Err(e) => {
                    self.store.conn.execute(
                        "UPDATE send_queue SET attempts = attempts + 1, last_error = ?2 WHERE id = ?1",
                        params![id, e.to_string()],
                    )?;
                }
            }
        }
        Ok(sent)
    }

    /// Tells the node how far this device has applied the log (§12.2).
    fn ack(&mut self) -> Result<(), Halt> {
        let Some(state) = self.store.meta_get::<SyncState>(META_SYNC)? else {
            return Ok(());
        };
        let acked: u64 = self.store.meta_get(META_ACKED)?.unwrap_or(0);
        if state.seq <= acked {
            return Ok(());
        }
        let ack = self
            .crypto
            .device_ack(state.seq, &mut self.store.counter())
            .map_err(ClientError::from)?;
        self.node.ack(&ack)?;
        Store::meta_set(&self.store.conn, META_ACKED, &state.seq)?;
        Ok(())
    }
}

/// Mail waiting for its key: local id, entry, this device's DeliveryReceipt.
type ReleasePending = (i64, Vec<u8>, Vec<u8>);

/// Errors that end a sync pass: the link is down or the node asked for a
/// pause. Any other refusal is about one item, which waits on its own.
fn halts(e: &NodeError) -> bool {
    matches!(e, NodeError::Unreachable(_) | NodeError::RetryAfter { .. })
}

/// Why a sync pass stopped.
enum Halt {
    Node(NodeError),
    Local(ClientError),
}

impl From<NodeError> for Halt {
    fn from(e: NodeError) -> Self {
        Self::Node(e)
    }
}

impl From<ClientError> for Halt {
    fn from(e: ClientError) -> Self {
        Self::Local(e)
    }
}

impl From<rusqlite::Error> for Halt {
    fn from(e: rusqlite::Error) -> Self {
        Self::Local(e.into())
    }
}

fn oid_of(bytes: &[u8]) -> Result<[u8; 32], ClientError> {
    bytes
        .try_into()
        .map_err(|_| ClientError::Store("bad stored certificate id".into()))
}

/// The note kept with a message this device refused: the reason for the
/// user, and the status-3 reason code it sent (§11.4 step 7).
fn rejection_note(r: &crate::crypto::Rejection) -> String {
    format!("{} (reason code {})", r.detail, r.code)
}

/// The reason code in a note [`rejection_note`] wrote.
fn rejection_code(note: &str) -> Option<u8> {
    note.strip_suffix(')')?
        .rsplit_once("(reason code ")?
        .1
        .parse()
        .ok()
}

fn now_i(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

fn rank(state: &DeliveryState) -> u8 {
    match state {
        DeliveryState::Failed(_) => 0,
        // Held is worse news than plain waiting: it is shown first.
        DeliveryState::Held(_) => 1,
        DeliveryState::Waiting => 2,
        DeliveryState::Sent => 3,
        DeliveryState::Accepted => 4,
        DeliveryState::Delivered(_) => 5,
        DeliveryState::Read => 6,
    }
}

fn least_advanced(recipients: &[RecipientStatus]) -> DeliveryState {
    recipients
        .iter()
        .map(|r| r.state.clone())
        .min_by_key(rank)
        .unwrap_or(DeliveryState::Waiting)
}

/// A page must continue the log exactly where the cursor stands.
fn check_page(
    state: Option<&SyncState>,
    entries: &[LogEntry],
    after: &SyncState,
) -> Result<(), Halt> {
    let gap = |detail: &str| {
        Halt::Node(NodeError::Status {
            code: 8,
            detail: format!("the server's log page is inconsistent: {detail}"),
        })
    };
    let mut expected = match state {
        Some(s) if s.log_epoch == after.log_epoch => s.seq + 1,
        Some(_) => return Err(gap("the log epoch changed without a resync")),
        None => entries.first().map_or(after.seq + 1, |e| e.seq),
    };
    for entry in entries {
        if entry.seq != expected {
            return Err(gap("missing or repeated entries"));
        }
        expected += 1;
    }
    if after.seq + 1 != expected {
        return Err(gap("the cursor does not match the entries"));
    }
    Ok(())
}

/// Chunks asked for in one ChunkGet.
const FETCH_BATCH: usize = 8;

/// Chunk sizes a file may be cut into (design §11.6: powers of two).
const MIN_CHUNK_SIZE: u64 = 4 * 1024;
const MAX_CHUNK_SIZE: u64 = 1024 * 1024;

/// A received file (or long body) being fetched.
struct FetchFile {
    message_id: i64,
    idx: i64,
    root: [u8; 32],
    count: u64,
    chunk_size: u64,
    long_body: bool,
}

/// Chunks of `root` not held whole yet, with the bytes held of each.
fn missing_chunks(
    conn: &rusqlite::Connection,
    root: &[u8; 32],
    count: u64,
) -> Result<Vec<(u64, u64)>, ClientError> {
    let mut stmt =
        conn.prepare_cached("SELECT idx, length(data), complete FROM blob_chunks WHERE root = ?1")?;
    let held: Vec<(i64, i64, bool)> = stmt
        .query_map([root.to_vec()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    Ok((0..count)
        .filter_map(|i| match held.iter().find(|h| h.0 == i as i64) {
            Some((_, _, true)) => None,
            Some((_, len, false)) => Some((i, u64::try_from(*len).unwrap_or(0))),
            None => Some((i, 0)),
        })
        .collect())
}

/// What [`store_piece`] made of a piece.
enum Stored {
    /// Kept, ignored, or dropped to be fetched again: the stream goes on.
    GoOn,
    /// It took its chunk past the longest the sender's signed chunk size
    /// allows: the file can never be whole, and the stream stops.
    TooLong,
}

/// Adds a fetched piece to its chunk. A piece that does not continue
/// exactly where the held bytes end is ignored; a chunk whose id does
/// not check once whole is dropped and fetched again. A chunk that would
/// grow past its longest possible size is dropped, and reported, so the
/// file fails rather than spending the link on it every pass.
fn store_piece(
    conn: &rusqlite::Connection,
    f: &FetchFile,
    ids: &[[u8; 32]],
    piece: &ChunkPiece,
) -> Result<Stored, ClientError> {
    let Some(expected) = usize::try_from(piece.index).ok().and_then(|i| ids.get(i)) else {
        return Ok(Stored::GoOn);
    };
    let held: Option<(Vec<u8>, bool)> = conn
        .query_row(
            "SELECT data, complete FROM blob_chunks WHERE root = ?1 AND idx = ?2",
            params![f.root.to_vec(), now_i(piece.index)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let mut data = match held {
        Some((_, true)) => return Ok(Stored::GoOn),
        Some((d, false)) => d,
        None => Vec::new(),
    };
    if piece.offset != data.len() as u64 {
        return Ok(Stored::GoOn);
    }
    data.extend_from_slice(&piece.data);
    let max_len = f.chunk_size.saturating_add(16);
    let drop_it = |conn: &rusqlite::Connection| {
        conn.execute(
            "DELETE FROM blob_chunks WHERE root = ?1 AND idx = ?2",
            params![f.root.to_vec(), now_i(piece.index)],
        )
    };
    if data.len() as u64 > max_len {
        drop_it(conn)?;
        return Ok(Stored::TooLong);
    }
    let whole = piece.last || data.len() as u64 == max_len;
    if whole && chunk_id(&data) != *expected {
        drop_it(conn)?;
        return Ok(Stored::GoOn);
    }
    conn.execute(
        "INSERT INTO blob_chunks (root, idx, data, complete) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (root, idx) DO UPDATE SET data = excluded.data, complete = excluded.complete",
        params![f.root.to_vec(), now_i(piece.index), data, whole],
    )?;
    Ok(Stored::GoOn)
}

/// Bytes of `root`'s chunks held here, whole or not.
fn held_bytes(conn: &rusqlite::Connection, root: &[u8; 32]) -> Result<i64, ClientError> {
    Ok(conn.query_row(
        "SELECT coalesce(sum(length(data)), 0) FROM blob_chunks WHERE root = ?1",
        [root.to_vec()],
        |r| r.get(0),
    )?)
}

/// Deletes the fetched chunks of `root` unless another file still waits
/// on them.
fn drop_chunks(tx: &Transaction<'_>, root: &[u8; 32]) -> Result<(), ClientError> {
    tx.execute(
        "DELETE FROM blob_chunks WHERE root = ?1 AND NOT EXISTS (
             SELECT 1 FROM attachments WHERE root = ?1 AND data IS NULL AND failed = 0)",
        [root.to_vec()],
    )?;
    Ok(())
}

fn index_message(tx: &Transaction<'_>, id: i64) -> Result<(), ClientError> {
    tx.execute("DELETE FROM messages_fts WHERE rowid = ?1", [id])?;
    tx.execute(
        "INSERT INTO messages_fts (rowid, subject, body, people)
         SELECT id, subject, body,
                from_addr || ' ' || replace(to_addrs, char(10), ' ') || ' ' || replace(cc_addrs, char(10), ' ')
         FROM messages WHERE id = ?1",
        [id],
    )?;
    Ok(())
}

fn store_opened(tx: &Transaction<'_>, id: i64, m: &OpenedMessage) -> Result<(), ClientError> {
    tx.execute(
        "UPDATE messages SET state = 'open', note = NULL, from_addr = ?2, to_addrs = ?3,
             cc_addrs = ?4, subject = ?5, body = ?6, date_ms = ?7, read_requested = ?8,
             signature = ?9, opened = ?10, uid = ?11
         WHERE id = ?1",
        params![
            id,
            m.from,
            join_lines(&m.to),
            join_lines(&m.cc),
            m.subject,
            m.body,
            now_i(m.date_ms),
            m.read_receipt_requested,
            to_cbor(&m.signature),
            to_cbor(m),
            m.uid.to_vec(),
        ],
    )?;
    store_attachment_refs(tx, id, &m.attachments)?;
    index_message(tx, id)
}

/// Notes the files of an opened message (and its long body) for fetching.
fn store_attachment_refs(
    tx: &Transaction<'_>,
    id: i64,
    attachments: &[OpenedAttachment],
) -> Result<(), ClientError> {
    for (i, a) in attachments.iter().enumerate() {
        tx.execute(
            "INSERT OR IGNORE INTO attachments (message_id, idx, name, mime, size, long_body,
                 reference, root, count, chunk_size)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                id,
                i as i64,
                a.name,
                a.mime,
                now_i(a.size),
                a.long_body,
                a.reference,
                a.blob.root.to_vec(),
                now_i(a.blob.count),
                now_i(a.blob.chunk_size),
            ],
        )?;
    }
    Ok(())
}

fn statement_kind_tag(kind: &StatementKind) -> (&'static str, Option<i64>) {
    match kind {
        StatementKind::Submit => ("submit", None),
        StatementKind::Submission => ("submission", None),
        StatementKind::Accept => ("accept", None),
        StatementKind::Delivery => ("delivery", None),
        StatementKind::Release => ("release", None),
        StatementKind::Read => ("read", None),
        StatementKind::CertifiedOpen => ("certified", None),
        StatementKind::Rejected { code } => ("rejected", Some(i64::from(*code))),
        StatementKind::Declined => ("declined", None),
        StatementKind::Bounce { reason } => ("bounce", Some(i64::from(*reason))),
    }
}

fn statement_kind_from_tag(tag: &str, code: Option<i64>) -> Option<StatementKind> {
    let code = || code.and_then(|c| u8::try_from(c).ok());
    Some(match tag {
        "submit" => StatementKind::Submit,
        "submission" => StatementKind::Submission,
        "accept" => StatementKind::Accept,
        "delivery" => StatementKind::Delivery,
        "release" => StatementKind::Release,
        "read" => StatementKind::Read,
        "certified" => StatementKind::CertifiedOpen,
        "rejected" => StatementKind::Rejected { code: code()? },
        "declined" => StatementKind::Declined,
        "bounce" => StatementKind::Bounce { reason: code()? },
        _ => return None,
    })
}

fn insert_receipt(
    tx: &Transaction<'_>,
    info: &StatementInfo,
    statement: &[u8],
    stamp: Option<&[u8]>,
) -> Result<(), ClientError> {
    let (kind, code) = statement_kind_tag(&info.kind);
    tx.execute(
        "INSERT OR IGNORE INTO receipts (oid, msg_id, kind, code, mailbox, device, at_ms, statement,
             stamp, home)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            info.oid.0.to_vec(),
            id_blob(&info.msg_id),
            kind,
            code,
            info.mailbox.map(|m| m.0.to_vec()),
            info.device.map(|d| d.to_vec()),
            now_i(info.at_ms),
            statement,
            stamp,
            info.home.map(|h| h.to_vec()),
        ],
    )?;
    Ok(())
}

fn mark_submitted(
    tx: &Transaction<'_>,
    msg_id: &[u8],
    outbox_id: i64,
    receipt: &[u8],
) -> Result<(), ClientError> {
    tx.execute(
        "UPDATE submissions SET state = 'submitted', receipt = ?2, last_error = NULL, blobs = ?3
         WHERE msg_id = ?1 AND state IN ('sealed', 'failed')",
        // The node holds the files now: the sealed copies here go.
        params![msg_id, receipt, to_cbor(&Vec::<SealedBlob>::new())],
    )?;
    settle_outbox(tx, outbox_id)
}

/// Sets an outbox item's state from its variants: still sealed while any
/// variant waits; submitted once none waits and the node took at least one
/// (a variant refused for good shows as failed for its recipients); failed
/// only if every variant was refused.
fn settle_outbox(tx: &Transaction<'_>, outbox_id: i64) -> Result<(), ClientError> {
    let (sealed, submitted): (i64, i64) = tx.query_row(
        "SELECT count(*) FILTER (WHERE state = 'sealed'),
                count(*) FILTER (WHERE state = 'submitted')
         FROM submissions WHERE outbox_id = ?1",
        [outbox_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if sealed > 0 {
        return Ok(());
    }
    if submitted > 0 {
        tx.execute(
            "UPDATE outbox SET state = 'submitted', error = NULL WHERE id = ?1",
            [outbox_id],
        )?;
        tx.execute(
            "UPDATE messages SET state = 'sent' WHERE outbox_id = ?1",
            [outbox_id],
        )?;
    } else {
        tx.execute(
            "UPDATE outbox SET state = 'failed',
                 error = (SELECT last_error FROM submissions
                          WHERE outbox_id = ?1 AND state = 'failed' LIMIT 1)
             WHERE id = ?1",
            [outbox_id],
        )?;
    }
    Ok(())
}

/// The statements this device counts, as the transaction sees them: what
/// a receipt that names one is settled by (design v1.4 row 38).
struct TxStatements<'a, 'c>(&'a Transaction<'c>);

impl CountedStatements for TxStatements<'_, '_> {
    fn statement(&self, oid: &Oid) -> Option<Vec<u8>> {
        self.0
            .query_row(
                "SELECT statement FROM receipts WHERE oid = ?1",
                [oid.0.to_vec()],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }
}

/// Counts a verified statement: stores it, and if it is the node's
/// SubmissionReceipt, marks the submission done.
fn count_statement(
    tx: &Transaction<'_>,
    info: &StatementInfo,
    statement: &[u8],
    stamp: Option<&[u8]>,
) -> Result<(), ClientError> {
    insert_receipt(tx, info, statement, stamp)?;
    if info.kind == StatementKind::Submission {
        // The node filed our submission even if its reply was lost: stop
        // resending.
        let row: Option<i64> = tx
            .query_row(
                "SELECT outbox_id FROM submissions WHERE msg_id = ?1",
                [id_blob(&info.msg_id)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(outbox_id) = row {
            mark_submitted(tx, &id_blob(&info.msg_id), outbox_id, statement)?;
        }
    }
    Ok(())
}

/// Keeps a statement (kind 2) or read capsule (kind 3) that does not count,
/// whole, with what it claims and why, so it can be checked again if it
/// waits and the user can be told (design v1.4 row 38).
/// Why one receipt kept for a sent message does not count, and the
/// recipient it was settled to, if it was (design v1.4 row 38).
struct NotCountedLine {
    mailbox: Option<MailboxId>,
    home: Option<[u8; 32]>,
    line: String,
}

impl NotCountedLine {
    /// Whether it goes on the line of the recipient (`home`, `mailbox`):
    /// it was settled to that very recipient. One settled to no one, or
    /// for a recipient whose home this message did not keep, goes under
    /// the message: never on a line by an unchecked claim, or by a mailbox
    /// id alone, which a namesake on another node shares.
    fn names(&self, mailbox: &MailboxId, home: Option<[u8; 32]>) -> bool {
        match (self.mailbox, self.home, home) {
            (Some(m), Some(a), Some(b)) => m == *mailbox && a == b,
            _ => false,
        }
    }
}

fn hold_receipt(
    tx: &Transaction<'_>,
    (epoch, seq): (&[u8], i64),
    kind: i64,
    body: &[u8],
    stamp: Option<&[u8]>,
    not: &NotCounted,
) -> Result<(), ClientError> {
    let (claim, code) = match &not.kind {
        Some(k) => {
            let (tag, code) = statement_kind_tag(k);
            (Some(tag), code)
        }
        None => (None, None),
    };
    tx.execute(
        "INSERT OR REPLACE INTO raw_entries (log_epoch, seq, kind, body, note, msg_id, claim,
             claim_code, mailbox, stamp, waits, home)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            epoch,
            seq,
            kind,
            body,
            not.why,
            not.msg_id.as_ref().map(id_blob),
            claim,
            code,
            not.mailbox.map(|m| m.0.to_vec()),
            stamp,
            not.waits,
            not.home.map(|h| h.to_vec()),
        ],
    )?;
    Ok(())
}

/// Applies one log entry inside the page's transaction. Every entry is
/// idempotent: applying the same entry twice changes nothing. Returns the
/// message a receipt counted for, if one did.
fn apply_entry(
    tx: &Transaction<'_>,
    crypto: &dyn MailCrypto,
    epoch: [u8; 8],
    entry: &LogEntry,
) -> Result<Option<MessageId>, ClientError> {
    let seq = i64::try_from(entry.seq).unwrap_or(i64::MAX);
    let at = (epoch, seq);
    match &entry.body {
        EntryBody::IncomingMail(mail) => {
            tx.execute(
                "INSERT OR IGNORE INTO messages (msg_id, folder, state, filed_seq, date_ms, incoming)
                 VALUES (?1, 'inbox', 'new', ?2, ?3, ?4)",
                params![id_blob(&mail.msg_id), seq, now_i(entry.filed_hlc >> 16), to_cbor(mail)],
            )?;
        }
        EntryBody::Statement { statement, stamp } => {
            match crypto.verify_statement(statement, stamp.as_deref(), &TxStatements(tx)) {
                Ok(info) => {
                    count_statement(tx, &info, statement, stamp.as_deref())?;
                    return Ok(Some(info.msg_id));
                }
                Err(not) => hold_receipt(tx, (&epoch, seq), 2, statement, stamp.as_deref(), &not)?,
            }
        }
        EntryBody::ReadCapsule {
            msg_id,
            capsule,
            stamp,
        } => match crypto.open_capsule(msg_id, capsule, stamp, &TxStatements(tx)) {
            Ok(info) => {
                insert_receipt(tx, &info, capsule, Some(stamp))?;
                return Ok(Some(info.msg_id));
            }
            Err(mut not) => {
                not.msg_id = Some(*msg_id);
                hold_receipt(tx, (&epoch, seq), 3, capsule, Some(stamp), &not)?;
            }
        },
        EntryBody::SentCopy(copy) => apply_sent_copy(tx, crypto, at, copy)?,
        EntryBody::SyncOp(op) => keep_raw(tx, at, 5, op, "sync operations are not applied yet")?,
        EntryBody::Other { kind, body } => keep_raw(
            tx,
            at,
            i64::from(*kind),
            body,
            "not processed by this version",
        )?,
    }
    Ok(None)
}

fn apply_sent_copy(
    tx: &Transaction<'_>,
    crypto: &dyn MailCrypto,
    at: ([u8; 8], i64),
    copy: &SentCopy,
) -> Result<(), ClientError> {
    let id = id_blob(&copy.msg_id);
    // This device's own submission, or a copy already applied.
    let known: i64 = tx.query_row(
        "SELECT (SELECT count(*) FROM messages WHERE msg_id = ?1 AND folder = 'sent')
              + (SELECT count(*) FROM submissions WHERE msg_id = ?1)",
        [&id],
        |r| r.get(0),
    )?;
    if known > 0 {
        return Ok(());
    }
    // Sent from another of the user's devices.
    let m = match crypto.open_sent_copy(copy) {
        Ok(m) => m,
        Err(e) => return keep_raw(tx, at, 6, &copy.entry, &format!("did not open: {e}")),
    };
    // A Bcc variant names its Bcc recipient; the main variant names the
    // others (§11.3).
    let recipients: Vec<(String, MailboxId)> = m
        .mailboxes
        .iter()
        .filter(|(a, _)| {
            if m.bcc.is_empty() {
                m.to.contains(a) || m.cc.contains(a)
            } else {
                m.bcc.contains(a)
            }
        })
        .cloned()
        .collect();
    let homes: Vec<(String, [u8; 32])> = m
        .homes
        .iter()
        .filter(|(a, _)| recipients.iter().any(|(r, _)| r == a))
        .cloned()
        .collect();
    // Variants of one message share its uid: they become one sent message.
    let existing: Option<(i64, Vec<u8>)> = tx
        .query_row(
            "SELECT m.outbox_id, o.composed FROM messages m JOIN outbox o ON o.id = m.outbox_id
             WHERE m.uid = ?1 AND m.folder = 'sent'",
            [m.uid.to_vec()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let outbox_id = match existing {
        Some((outbox_id, composed)) => {
            let mut composed: Composed = from_cbor(&composed)?;
            for a in &m.bcc {
                if !composed.bcc.contains(a) {
                    composed.bcc.push(a.clone());
                }
            }
            tx.execute(
                "UPDATE outbox SET composed = ?2 WHERE id = ?1",
                params![outbox_id, to_cbor(&composed)],
            )?;
            outbox_id
        }
        None => {
            tx.execute(
                "INSERT INTO outbox (created_ms, state, composed) VALUES (?1, 'submitted', ?2)",
                params![
                    now_i(m.date_ms),
                    to_cbor(&Composed {
                        from: m.from.clone(),
                        to: m.to.clone(),
                        cc: m.cc.clone(),
                        bcc: m.bcc.clone(),
                        subject: m.subject.clone(),
                        body: m.body.clone(),
                        in_reply_to: m.in_reply_to,
                        read_receipt: m.read_receipt_requested,
                        certified_read: false,
                        created_ms: m.date_ms,
                        attachments: Vec::new(),
                    })
                ],
            )?;
            let outbox_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO messages (msg_id, uid, folder, state, outbox_id, filed_seq, from_addr,
                     to_addrs, cc_addrs, subject, body, date_ms, seen, read_requested, signature,
                     opened)
                 VALUES (?1, ?2, 'sent', 'sent', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?13)",
                params![
                    id,
                    m.uid.to_vec(),
                    outbox_id,
                    at.1,
                    m.from,
                    join_lines(&m.to),
                    join_lines(&m.cc),
                    m.subject,
                    m.body,
                    now_i(m.date_ms),
                    m.read_receipt_requested,
                    to_cbor(&m.signature),
                    to_cbor(&m),
                ],
            )?;
            let row = tx.last_insert_rowid();
            store_attachment_refs(tx, row, &m.attachments)?;
            index_message(tx, row)?;
            outbox_id
        }
    };
    // The node filed it, so it was submitted; receipts attach by msg_id.
    tx.execute(
        "INSERT OR IGNORE INTO submissions (msg_id, outbox_id, recipients, submission, blobs, state,
             homes)
         VALUES (?1, ?2, ?3, x'', ?4, 'submitted', ?5)",
        params![
            id,
            outbox_id,
            to_cbor(&recipients),
            to_cbor(&Vec::<SealedBlob>::new()),
            to_cbor(&homes)
        ],
    )?;
    // Kept as filed, with its key-9 list: from them this device rebuilds
    // the Envelopes and checks what its server signed for (§11.3).
    Store::meta_set(tx, &sent_copy_key(&copy.msg_id), copy)?;
    Ok(())
}

/// The `meta` key of the Sent copy of variant `msg_id`.
fn sent_copy_key(msg_id: &MessageId) -> String {
    let hex: String = msg_id.0.iter().map(|b| format!("{b:02x}")).collect();
    format!("sent_copy/{hex}")
}

fn keep_raw(
    tx: &Transaction<'_>,
    (epoch, seq): ([u8; 8], i64),
    kind: i64,
    body: &[u8],
    note: &str,
) -> Result<(), ClientError> {
    tx.execute(
        "INSERT OR REPLACE INTO raw_entries (log_epoch, seq, kind, body, note)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![epoch.to_vec(), seq, kind, body, note],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeNode, ManualClock, SeededRng, TestCrypto, TestDirectory, unique};
    use crate::{MemoryVault, Params};

    fn open(node: &FakeNode, clock: &ManualClock, address: &str, vault: &MemoryVault) -> Client {
        open_with_directory(node, clock, address, vault).0
    }

    /// The same, with the crypto layer's view of the directory.
    fn open_with_directory(
        node: &FakeNode,
        clock: &ManualClock,
        address: &str,
        vault: &MemoryVault,
    ) -> (Client, TestDirectory) {
        let dir =
            std::env::temp_dir().join(format!("mm-client-ut-{}-{}", std::process::id(), unique()));
        std::fs::create_dir_all(&dir).unwrap();
        let seed = unique() + 1;
        let crypto = TestCrypto::new(
            address,
            Box::new(clock.clone()),
            Box::new(SeededRng::new(seed)),
        );
        let directory = crypto.directory();
        let parts = ClientParts {
            node: Box::new(node.link(address)),
            crypto: Box::new(crypto),
            clock: Box::new(clock.clone()),
            rng: Box::new(SeededRng::new(seed ^ 0xabcdef)),
            params: Params::default(),
        };
        let client = Client::open(&dir.join("mailbox.db"), address, vault, parts).unwrap();
        (client, directory)
    }

    fn settle(c: &mut Client) {
        for _ in 0..20 {
            let r = c.sync_now().unwrap();
            if r.submitted == 0 && r.pulled == 0 && r.opened == 0 && r.receipts_sent == 0 {
                return;
            }
        }
        panic!("sync did not settle");
    }

    /// Bob's mail with `files` files of `len` bytes each and `body`, held
    /// on a severe link so nothing of them is fetched; returns his
    /// message's id.
    fn files_waiting_at_bob(
        node: &FakeNode,
        clock: &ManualClock,
        body: &str,
        files: usize,
        len: usize,
    ) -> (Client, LocalId) {
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        node.set_user_link_speed("bob@south", LinkSpeed::Severe);
        let (va, vb) = (MemoryVault::default(), MemoryVault::default());
        let mut a = open(node, clock, "alice@north", &va);
        let mut b = open(node, clock, "bob@south", &vb);
        a.send(&Draft {
            to: "bob@south".into(),
            subject: "s".into(),
            body: body.into(),
            attachments: (0..files)
                .map(|n| Attachment {
                    name: format!("big{n}.bin"),
                    mime: "application/octet-stream".into(),
                    data: (0..len).map(|i| ((i + n) * 31 % 251) as u8).collect(),
                })
                .collect(),
            ..Draft::default()
        })
        .unwrap();
        settle(&mut a);
        settle(&mut b);
        let id = b.list(Folder::Inbox).unwrap()[0].id;
        (b, id)
    }

    /// A sender cannot make a large file look small to have a slow link
    /// fetch it unasked: what its chunks take counts, not the size it
    /// states (design §14.1).
    #[test]
    fn a_file_stated_small_with_large_chunks_still_waits() {
        let node = FakeNode::new();
        let clock = ManualClock::new(1_800_000_000_000);
        let (mut b, id) = files_waiting_at_bob(&node, &clock, "see the file", 1, 300_000);
        b.store
            .conn
            .execute(
                "UPDATE attachments SET size = 1 WHERE message_id = ?1",
                [id.0],
            )
            .unwrap();
        node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
        settle(&mut b);
        b.sync_now().unwrap();
        let f = &b.message(id).unwrap().attachments[0];
        assert_eq!(f.size, 1);
        assert!(
            matches!(f.state, AttachmentState::OnRequest { .. }),
            "{f:?}"
        );
        assert!(f.download_bytes >= 300_000, "{f:?}");
        assert_eq!(node.pieces_served(), 0);
    }

    /// A sender that signs a smaller chunk size than its chunks have cannot
    /// make a slow link fetch a large file unasked, nor spend the link on it
    /// every pass: the first piece past the signed size fails the file and
    /// stops the stream.
    #[test]
    fn chunks_larger_than_signed_fail_the_file_at_once() {
        let node = FakeNode::new();
        let clock = ManualClock::new(1_800_000_000_000);
        let (mut b, id) = files_waiting_at_bob(&node, &clock, "see the file", 1, 300_000);
        let real: i64 = b
            .store
            .conn
            .query_row(
                "SELECT chunk_size FROM attachments WHERE message_id = ?1",
                [id.0],
                |r| r.get(0),
            )
            .unwrap();
        assert!(real >= 16 * 1024, "{real}");
        // What a lying sender would sign: small enough for a constrained
        // link to fetch at once.
        b.store
            .conn
            .execute(
                "UPDATE attachments SET size = 1, chunk_size = 4096 WHERE message_id = ?1",
                [id.0],
            )
            .unwrap();
        let f = &b.message(id).unwrap().attachments[0];
        assert!(f.download_bytes < 256 * 1024, "{f:?}");
        node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
        settle(&mut b);
        let f = &b.message(id).unwrap().attachments[0];
        assert!(
            matches!(&f.state, AttachmentState::Failed(why) if why.contains("larger than the sender said")),
            "{f:?}"
        );
        // The fake node serves 4 KiB pieces: one fits the signed size, the
        // next goes past it and ends the stream.
        let served = node.pieces_served();
        assert_eq!(served, 2);
        for _ in 0..3 {
            b.sync_now().unwrap();
        }
        assert_eq!(
            node.pieces_served(),
            served,
            "a failed file is not fetched again"
        );
        let held: i64 = b
            .store
            .conn
            .query_row("SELECT count(*) FROM blob_chunks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(held, 0);
    }

    /// Only a message's first long body comes unasked on a slow link, and
    /// only up to `eager_body_max_bytes`: a sender cannot pass files off as
    /// long bodies to skip the ask.
    #[test]
    fn files_passed_off_as_long_bodies_still_wait() {
        // The only long body, but over the cap.
        let node = FakeNode::new();
        let clock = ManualClock::new(1_800_000_000_000);
        let (mut b, id) = files_waiting_at_bob(&node, &clock, "see the file", 1, 1_200_000);
        b.store
            .conn
            .execute(
                "UPDATE attachments SET long_body = 1 WHERE message_id = ?1",
                [id.0],
            )
            .unwrap();
        settle(&mut b);
        b.sync_now().unwrap();
        let d = b.message(id).unwrap();
        assert!(d.body_waits.is_some(), "{d:?}");
        assert!(
            d.locked_reason
                .as_deref()
                .is_some_and(|r| r.contains("when you ask")),
            "{:?}",
            d.locked_reason
        );
        assert_eq!(node.pieces_served(), 0);

        // Two parts passed off as long bodies: one may come unasked as the
        // message's text, the other waits like a file.
        let node = FakeNode::new();
        let (mut b, id) = files_waiting_at_bob(&node, &clock, "see the files", 2, 300_000);
        b.store
            .conn
            .execute(
                "UPDATE attachments SET long_body = 1 WHERE message_id = ?1",
                [id.0],
            )
            .unwrap();
        settle(&mut b);
        b.sync_now().unwrap();
        let held: i64 = b
            .store
            .conn
            .query_row(
                "SELECT count(*) FROM attachments WHERE message_id = ?1 AND data IS NOT NULL",
                [id.0],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held, 1, "one part came, the other waits");
        assert!(b.message(id).unwrap().body_waits.is_some());
    }

    /// Sent mail and receipts stored before homes were kept (schema 2)
    /// still count by mailbox alone, so an upgrade loses no state (design
    /// v1.4 row 34 (a)).
    #[test]
    fn rows_stored_without_homes_match_by_mailbox() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let (va, vb) = (MemoryVault::default(), MemoryVault::default());
        let mut a = open(&node, &clock, "alice@north", &va);
        let mut b = open(&node, &clock, "bob@south", &vb);
        let id = a
            .send(&Draft {
                to: "bob@south".into(),
                subject: "s".into(),
                body: "b".into(),
                ..Draft::default()
            })
            .unwrap();
        settle(&mut a);
        settle(&mut b);
        settle(&mut a);
        let state = |a: &Client| a.message(id).unwrap().recipients[0].state.clone();
        assert_eq!(state(&a), DeliveryState::Delivered(1));
        for forget in [
            "UPDATE receipts SET home = NULL",
            "UPDATE submissions SET homes = NULL",
        ] {
            a.store.conn.execute_batch(forget).unwrap();
            assert_eq!(state(&a), DeliveryState::Delivered(1), "after {forget}");
        }
    }

    /// Design v1.4 row 38: a receipt whose signer this device does not
    /// know yet is kept, says why on its recipient's line, is not checked
    /// again while nothing changed, and counts once the directory changes.
    #[test]
    fn a_receipt_that_waits_counts_once_the_directory_changes() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let (va, vb) = (MemoryVault::default(), MemoryVault::default());
        let (mut a, seen) = open_with_directory(&node, &clock, "alice@north", &va);
        let mut b = open(&node, &clock, "bob@south", &vb);
        seen.hide("bob@south");
        let id = a
            .send(&Draft {
                to: "bob@south".into(),
                subject: "s".into(),
                body: "b".into(),
                ..Draft::default()
            })
            .unwrap();
        settle(&mut a);
        settle(&mut b);
        settle(&mut a);
        let bob = |a: &Client| a.message(id).unwrap().recipients.remove(0);
        let why = "A delivery receipt does not count yet: the device that signed it is not one \
                   of bob@south's devices that this computer knows";
        assert_eq!(bob(&a).state, DeliveryState::Accepted);
        assert_eq!(bob(&a).not_counted, vec![why.to_owned()]);
        // Nothing changed: the next pass leaves it as it was.
        a.sync_now().unwrap();
        assert_eq!(bob(&a).state, DeliveryState::Accepted);
        seen.show("bob@south");
        a.sync_now().unwrap();
        assert_eq!(bob(&a).state, DeliveryState::Delivered(1));
        assert!(bob(&a).not_counted.is_empty(), "{:?}", bob(&a));
        let held: i64 = a
            .store
            .conn
            .query_row("SELECT count(*) FROM raw_entries", [], |r| r.get(0))
            .unwrap();
        assert_eq!(held, 0, "a receipt that counts is no longer kept aside");
    }

    /// A certified read receipt that does not count yet is named as one on
    /// its recipient's line, not as a server's receipt.
    #[test]
    fn a_certified_read_that_waits_is_named_as_one() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let va = MemoryVault::default();
        let (mut a, seen) = open_with_directory(&node, &clock, "alice@north", &va);
        seen.hide("bob@south");
        let id = a
            .send(&Draft {
                to: "bob@south".into(),
                subject: "s".into(),
                body: "b".into(),
                ..Draft::default()
            })
            .unwrap();
        settle(&mut a);
        let msg_id = a.variants(id).unwrap()[0];
        node.file_device_statement(
            "alice@north",
            "bob@south",
            StatementKind::CertifiedOpen,
            &msg_id,
        );
        a.sync_now().unwrap();
        let bob = a.message(id).unwrap().recipients.remove(0);
        assert_eq!(
            bob.not_counted,
            vec![
                "A certified read receipt does not count yet: the device that signed it is not \
                 one of bob@south's devices that this computer knows"
                    .to_owned()
            ]
        );
    }

    /// A receipt that waits for the statement it names counts as soon as
    /// that statement counts, with no change to the directory: when both
    /// come in one pull, the first naming the second, and when both waited
    /// and one check of the held receipts counts the second before the
    /// first (design v1.4 row 38).
    #[test]
    fn a_receipt_counts_once_the_statement_it_names_counts() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let va = MemoryVault::default();
        let (mut a, seen) = open_with_directory(&node, &clock, "alice@north", &va);
        let send = |a: &mut Client| {
            let id = a
                .send(&Draft {
                    to: "bob@south".into(),
                    subject: "s".into(),
                    body: "b".into(),
                    read_receipt: true,
                    ..Draft::default()
                })
                .unwrap();
            settle(a);
            (id, a.variants(id).unwrap()[0])
        };
        // Bob's device's two receipts, filed in Alice's log, the first
        // naming the second.
        let receipts = |msg_id: &MessageId| {
            let file = |kind| node.file_device_statement("alice@north", "bob@south", kind, msg_id);
            let first = file(StatementKind::Delivery);
            let second = file(StatementKind::Read);
            seen.names(&first, &second);
        };
        let state = |a: &Client, id| a.message(id).unwrap().recipients[0].state.clone();
        let held = |a: &Client| -> i64 {
            a.store
                .conn
                .query_row("SELECT count(*) FROM raw_entries", [], |r| r.get(0))
                .unwrap()
        };

        let (id, msg_id) = send(&mut a);
        receipts(&msg_id);
        a.sync_now().unwrap();
        assert_eq!(state(&a, id), DeliveryState::Read);
        assert_eq!(held(&a), 0, "{:?}", a.message(id).unwrap().recipients);

        seen.hide("bob@south");
        let (id, msg_id) = send(&mut a);
        receipts(&msg_id);
        a.sync_now().unwrap();
        assert_eq!(state(&a, id), DeliveryState::Accepted);
        assert_eq!(held(&a), 2);
        seen.show("bob@south");
        a.sync_now().unwrap();
        assert_eq!(state(&a, id), DeliveryState::Read);
        assert_eq!(held(&a), 0, "{:?}", a.message(id).unwrap().recipients);
    }

    /// When the directory changes, every receipt that waits is checked
    /// again; when a receipt counts, only those of its message, as only
    /// they can name it. So receipts piled on one message add no work to
    /// the sync of another's (design v1.4 row 38).
    #[test]
    fn a_counted_receipt_rechecks_only_its_message_s_waiting_receipts() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let va = MemoryVault::default();
        let (mut a, seen) = open_with_directory(&node, &clock, "alice@north", &va);
        let send = |a: &mut Client| {
            let id = a
                .send(&Draft {
                    to: "bob@south".into(),
                    subject: "s".into(),
                    body: "b".into(),
                    ..Draft::default()
                })
                .unwrap();
            settle(a);
            a.variants(id).unwrap()[0]
        };
        let file = |kind, msg_id: &MessageId| {
            node.file_device_statement("alice@north", "bob@south", kind, msg_id)
        };
        // A receipt of the first message that names what never comes.
        let first = send(&mut a);
        let waiting = file(StatementKind::Read, &first);
        seen.names(&waiting, b"never filed");
        a.sync_now().unwrap();
        assert_eq!(seen.checked(&waiting), 1);
        // The second message's receipts count: the first's is not checked.
        let second = send(&mut a);
        let delivery = file(StatementKind::Delivery, &second);
        a.sync_now().unwrap();
        assert_eq!(seen.checked(&delivery), 1, "it counted when it came");
        assert_eq!(seen.checked(&waiting), 1);
        // A receipt of the first message counts: its waiting one is checked.
        file(StatementKind::Delivery, &first);
        a.sync_now().unwrap();
        assert_eq!(seen.checked(&waiting), 2);
        // Within one check, a receipt that counts has only its own
        // message's waiting ones checked again, pass after pass: a read
        // naming a delivery that names a statement filed after both.
        let read = file(StatementKind::Read, &second);
        let delivery = file(StatementKind::Delivery, &second);
        let named = file(StatementKind::Delivery, &second);
        seen.names(&read, &delivery);
        seen.names(&delivery, &named);
        a.sync_now().unwrap();
        assert_eq!((seen.checked(&read), seen.checked(&delivery)), (3, 2));
        assert_eq!(seen.checked(&waiting), 2);
        // The directory changes: every receipt that waits is checked.
        seen.show("nobody@south");
        a.sync_now().unwrap();
        assert_eq!(seen.checked(&waiting), 3);
        a.sync_now().unwrap();
        assert_eq!(seen.checked(&waiting), 3, "nothing changed");
    }

    /// A receipt that does not count goes on a recipient's line only once
    /// it was settled to that recipient, by (home node, mailbox); otherwise
    /// on the message, worded as naming the message, so it is shown once
    /// and never under a recipient by an unchecked claim: not by a mailbox
    /// id alone, and not because the message has one recipient (design
    /// v1.4 row 38).
    #[test]
    fn a_receipt_that_does_not_count_is_shown_where_it_belongs() {
        let node = FakeNode::new();
        for user in ["alice@north", "bob@south", "carol@south"] {
            node.add_user(user);
        }
        let clock = ManualClock::new(1_800_000_000_000);
        let va = MemoryVault::default();
        let mut a = open(&node, &clock, "alice@north", &va);
        let id = a
            .send(&Draft {
                to: "bob@south, carol@south".into(),
                subject: "s".into(),
                body: "b".into(),
                ..Draft::default()
            })
            .unwrap();
        settle(&mut a);
        let msg_id = a.variants(id).unwrap()[0];
        let recipients: Vec<u8> = a
            .store
            .conn
            .query_row(
                "SELECT recipients FROM submissions WHERE msg_id = ?1",
                [id_blob(&msg_id)],
                |r| r.get(0),
            )
            .unwrap();
        let recipients: Vec<(String, MailboxId)> = from_cbor(&recipients).unwrap();
        let bob = recipients.iter().find(|(a, _)| a == "bob@south").unwrap().1;
        let homes: Vec<u8> = a
            .store
            .conn
            .query_row(
                "SELECT homes FROM submissions WHERE msg_id = ?1",
                [id_blob(&msg_id)],
                |r| r.get(0),
            )
            .unwrap();
        let homes: Vec<(String, [u8; 32])> = from_cbor(&homes).unwrap();
        let bob_s_home = homes.iter().find(|(a, _)| a == "bob@south").unwrap().1;
        for (seq, mailbox, home, claim, waits, note) in [
            (
                900,
                Some(bob),
                Some(bob_s_home),
                "delivery",
                true,
                "for Bob",
            ),
            (901, None, None, "read", true, "for no one"),
            (
                902,
                Some(MailboxId([9; 16])),
                Some([9; 32]),
                "delivery",
                false,
                "for a stranger",
            ),
            // A claim of Bob's mailbox that was never settled.
            (904, Some(bob), None, "rejected", false, "unsettled"),
            // Bob's mailbox id on another server is another recipient
            // (design v1.4 row 34 (a)).
            (
                903,
                Some(bob),
                Some([7; 32]),
                "accept",
                true,
                "for Bob's namesake",
            ),
        ] {
            a.store
                .conn
                .execute(
                    "INSERT INTO raw_entries (log_epoch, seq, kind, body, note, msg_id, claim,
                         mailbox, waits, home)
                     VALUES (x'00', ?1, 2, x'00', ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        seq,
                        note,
                        id_blob(&msg_id),
                        claim,
                        mailbox.map(|m| m.0.to_vec()),
                        waits,
                        home.map(|h| h.to_vec()),
                    ],
                )
                .unwrap();
        }
        let d = a.message(id).unwrap();
        let line = |a: &str| {
            d.recipients
                .iter()
                .find(|r| r.address == a)
                .unwrap()
                .not_counted
                .clone()
        };
        assert_eq!(
            line("bob@south"),
            vec!["A delivery receipt does not count yet: for Bob".to_owned()]
        );
        assert!(line("carol@south").is_empty());
        assert_eq!(
            d.not_counted,
            vec![
                "A receipt naming this message does not count yet: for no one".to_owned(),
                "A delivery receipt does not count: for a stranger".to_owned(),
                "A server's receipt does not count yet: for Bob's namesake".to_owned(),
                "A receipt naming this message does not count: unsettled".to_owned(),
            ]
        );
        // A send that failed shows them as well.
        a.store
            .conn
            .execute(
                "UPDATE outbox SET state = 'failed', error = 'x'
                 WHERE id = (SELECT outbox_id FROM submissions WHERE msg_id = ?1)",
                [id_blob(&msg_id)],
            )
            .unwrap();
        let d = a.message(id).unwrap();
        let bob = d
            .recipients
            .iter()
            .find(|r| r.address == "bob@south")
            .unwrap();
        assert_eq!(bob.state, DeliveryState::Failed("x".into()));
        assert_eq!(
            bob.not_counted,
            vec!["A delivery receipt does not count yet: for Bob".to_owned()]
        );
        assert_eq!(d.not_counted.len(), 4);

        // A message to Bob alone: what was not settled to him still goes
        // under the message, not on his line.
        let id = a
            .send(&Draft {
                to: "bob@south".into(),
                subject: "s".into(),
                body: "b".into(),
                ..Draft::default()
            })
            .unwrap();
        settle(&mut a);
        let msg_id = a.variants(id).unwrap()[0];
        let bob_s_mailbox = recipients.iter().find(|(a, _)| a == "bob@south").unwrap().1;
        for (seq, mailbox) in [(910, None), (911, Some(bob_s_mailbox))] {
            a.store
                .conn
                .execute(
                    "INSERT INTO raw_entries (log_epoch, seq, kind, body, note, msg_id, claim,
                         mailbox, waits)
                     VALUES (x'00', ?1, 2, x'00', 'x', ?2, 'rejected', ?3, 0)",
                    params![seq, id_blob(&msg_id), mailbox.map(|m| m.0.to_vec())],
                )
                .unwrap();
        }
        let d = a.message(id).unwrap();
        assert!(d.recipients[0].not_counted.is_empty(), "{d:?}");
        assert_eq!(
            d.not_counted,
            vec!["A receipt naming this message does not count: x".to_owned()]
        );
    }
}
