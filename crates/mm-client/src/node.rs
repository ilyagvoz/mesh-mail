//! The seam to the user's home node: the device-to-node operations of design
//! §8.5 that the client core uses. `mm-net` implements [`HomeNode`] over
//! QUIC; [`crate::testing::FakeNode`] implements it in memory.
//!
//! Signed objects cross this seam as opaque bytes. The transport decodes the
//! frame (CBOR, §3) into these types; [`crate::MailCrypto`] verifies and
//! interprets the signed parts.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::SealedBlob;
use crate::types::MailboxId;
use mm_core::MessageId;

/// How slow the link to the home node is, as its class says (design
/// §14.1): the client fetches files on its own only on a fast link.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkSpeed {
    /// LAN or WAN, or not known: files come as soon as their mail does.
    #[default]
    Fast,
    /// Constrained (under 512 kbit/s, over 400 ms RTT or over 3% loss):
    /// files up to [`crate::Params::eager_file_max_bytes`] come at once,
    /// larger ones when the user asks.
    Constrained,
    /// Severe (under 32 kbit/s, over 1.5 s RTT or over 10% loss): files
    /// come only when the user asks.
    Severe,
}

/// A device's position in its mailbox log (§12.2): the log's epoch and the
/// last `seq` the device has applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    pub log_epoch: [u8; 8],
    pub seq: u64,
}

/// Pull (op 20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullRequest {
    /// `None` on first contact: pull from the start of the log.
    pub state: Option<SyncState>,
    pub max_bytes: u32,
    pub max_items: u32,
}

/// One Pull response page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullPage {
    /// Entries after the requested `seq`, in order, gap-free.
    pub entries: Vec<LogEntry>,
    /// The state after the last entry of this page.
    pub state: SyncState,
    /// More entries are waiting.
    pub more: bool,
    /// MEK epochs with undelivered mail (§12.5).
    pub pending_epochs: Vec<u32>,
}

/// A mailbox log entry (§12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub filed_hlc: u64,
    pub body: EntryBody,
}

/// What a log entry holds, by kind (§12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryBody {
    /// Kind 1.
    IncomingMail(IncomingMail),
    /// Kind 2: a signed statement about one of the user's messages
    /// (SubmissionReceipt, AcceptReceipt, DeliveryReceipt, ReleaseReceipt,
    /// Bounce, ReadReceipt status 2, 3 or 4) and its Stamp, if any.
    Statement {
        statement: Vec<u8>,
        stamp: Option<Vec<u8>>,
    },
    /// Kind 3: a sealed status-1 read receipt for one of the user's sent
    /// messages, with its Stamp.
    ReadCapsule {
        msg_id: MessageId,
        capsule: Vec<u8>,
        stamp: Vec<u8>,
    },
    /// Kind 5: an encrypted sync operation (§12.4).
    SyncOp(Vec<u8>),
    /// Kind 6: the self copy of a message this user sent, from any device.
    SentCopy(SentCopy),
    /// Kinds 7, 8, 9 and any later kind. The client keeps these unread so a
    /// later version can process them.
    Other { kind: u8, body: Vec<u8> },
}

/// A kind-1 entry. `entry` is the entry body exactly as filed, which only
/// [`crate::MailCrypto`] interprets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncomingMail {
    #[serde(with = "crate::store::serde_msg_id")]
    pub msg_id: MessageId,
    /// Whether opening needs a status-2 read receipt (certified read).
    pub k3_required: bool,
    pub entry: Vec<u8>,
}

/// A kind-6 entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentCopy {
    #[serde(with = "crate::store::serde_msg_id")]
    pub msg_id: MessageId,
    pub entry: Vec<u8>,
    /// The list the entry's key 9 names (the Submission's key-4 list,
    /// design §11.3), when the node sent it with the entry. Nobody signs
    /// it: it is checked against the Submit before use.
    #[serde(default)]
    pub dests: Option<Vec<u8>>,
}

/// One address's directory objects from Lookup (op 33): its UserCert chain,
/// DeviceCerts, current KeyBundles and its node's NodeCert and NodeKeys, as
/// opaque bytes for [`crate::MailCrypto::seal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRecord {
    pub address: String,
    pub mailbox: MailboxId,
    pub material: Vec<u8>,
}

/// The node's answer to one DeliveryReceipt in a Release (op 24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseOutcome {
    pub msg_id: MessageId,
    /// The grant, or the node's status code for this message.
    pub result: Result<Vec<u8>, u16>,
}

/// A SendReceipt (op 26) body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutgoingReceipt {
    #[serde(with = "crate::store::serde_msg_id")]
    pub msg_id: MessageId,
    /// The sealed status-1 receipt for the sender.
    pub capsule: Option<Vec<u8>>,
    /// A status 2, 3 or 4 receipt, sent in clear.
    pub clear: Option<Vec<u8>>,
}

/// A page of a blob's manifest (ManifestGet, op 14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestPage {
    /// Chunk ids from the index asked for.
    pub ids: Vec<[u8; 32]>,
    /// The chunk count of the whole manifest.
    pub total: u64,
}

/// A piece of an encrypted chunk (ChunkGet, op 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkPiece {
    pub index: u64,
    /// Where in the chunk the piece starts.
    pub offset: u64,
    pub data: Vec<u8>,
    /// The chunk ends with this piece.
    pub last: bool,
}

/// Why a node call did not succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeError {
    /// No link: offline, timed out, or the session dropped. Retry later.
    Unreachable(String),
    /// Status 10: the sync cursor is no longer valid (§12.2).
    CursorExpired,
    /// Status 4 or 11: try again after this long.
    RetryAfter { ms: u64, status: u16 },
    /// Status 9 on Submit: a recipient's keys changed since sealing. The
    /// body carries their current directory records.
    StaleKeys { records: Vec<DirectoryRecord> },
    /// Any other status (§8.5). The client treats codes that cannot pass
    /// on retry (1–3, 6–8, 13, 16–19, 21, 22) as final for the item, and
    /// retries the rest (14, 15, 20, unknown codes) on that item's own wait.
    Status { code: u16, detail: String },
}

impl NodeError {
    /// Whether this means the link is down rather than a refusal.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Self::Unreachable(_))
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(why) => write!(f, "cannot reach the server: {why}"),
            Self::CursorExpired => f.write_str("the server asked for a full resync"),
            Self::RetryAfter { ms, status } => {
                write!(f, "the server is busy (status {status}); retry in {ms} ms")
            }
            Self::StaleKeys { .. } => f.write_str("a recipient's keys changed (status 9)"),
            Self::Status { code, detail } => {
                write!(f, "the server refused (status {code}): {detail}")
            }
        }
    }
}

impl std::error::Error for NodeError {}

/// Device-to-node operations the client core needs. Each call is one
/// request; implementations hold the session and may block for its
/// duration. All requests are idempotent (§8.5): a call cut off by a link
/// failure is simply made again.
pub trait HomeNode: Send {
    /// Pull (op 20).
    fn pull(&mut self, request: &PullRequest) -> Result<PullPage, NodeError>;
    /// Uploads an encrypted blob with ChunkPut (op 22), resuming where a
    /// previous upload stopped (the node says what it holds). Uploading a
    /// blob the node holds is a no-op.
    fn put_blob(&mut self, blob: &SealedBlob) -> Result<(), NodeError>;
    /// ManifestGet (op 14): a page of a blob's chunk ids from `start`.
    fn manifest_page(&mut self, root: &[u8; 32], start: u64) -> Result<ManifestPage, NodeError>;
    /// ChunkGet (op 9): pieces of the chunks in `want` (index, byte offset
    /// to start at), each handed to `on_piece` as it arrives, so a cut
    /// loses at most the piece in flight. When `on_piece` returns `false`
    /// the link stops the stream and returns `Ok`: what came after it is
    /// neither handed on nor, as far as the link can stop it, fetched.
    fn get_chunks(
        &mut self,
        root: &[u8; 32],
        want: &[(u64, u64)],
        on_piece: &mut dyn FnMut(ChunkPiece) -> bool,
    ) -> Result<(), NodeError>;
    /// Submit (op 23): returns the SubmissionReceipt. The same submission
    /// sent twice gets the same receipt and is queued once.
    fn submit(&mut self, submission: &[u8]) -> Result<Vec<u8>, NodeError>;
    /// Release (op 24): DeliveryReceipts in, grants out.
    fn release(&mut self, delivery_receipts: &[Vec<u8>]) -> Result<Vec<ReleaseOutcome>, NodeError>;
    /// SendReceipt (op 26): returns the Stamp.
    fn send_receipt(&mut self, receipt: &OutgoingReceipt) -> Result<Vec<u8>, NodeError>;
    /// Lookup (op 33). Addresses the node does not know are left out.
    fn lookup(&mut self, addresses: &[String]) -> Result<Vec<DirectoryRecord>, NodeError>;
    /// Ack (op 21) with a signed DeviceAck.
    fn ack(&mut self, device_ack: &[u8]) -> Result<(), NodeError>;
    /// OpenRelease (op 25, design §11.5 step 2): this device's signed
    /// status-2 ReadReceipt in, the K3 grant out. The node files the
    /// receipt for the sender and answers a repeat of it with the same
    /// grant, so a call whose answer was lost is made again with the same
    /// bytes.
    fn open_release(&mut self, read_receipt: &[u8]) -> Result<Vec<u8>, NodeError> {
        let _ = read_receipt;
        Err(NodeError::Status {
            code: 2,
            detail: "OpenRelease is not supported by this link".into(),
        })
    }
    /// The class of the link as it stands now (design §14.1). A link that
    /// cannot tell says [`LinkSpeed::Fast`], so files come as before.
    fn link_speed(&self) -> LinkSpeed {
        LinkSpeed::Fast
    }
    /// PublishKeys (op 28): the user's own certificates in, one status per
    /// object out (0 stored, 12 already held, 23 stored but not yet valid
    /// at the node's clock, design §11.4).
    fn publish_keys(&mut self, objects: &[Vec<u8>]) -> Result<Vec<u16>, NodeError> {
        let _ = objects;
        Err(NodeError::Status {
            code: 2,
            detail: "PublishKeys is not supported by this link".into(),
        })
    }
}
