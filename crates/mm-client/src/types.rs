//! The client's own view of mail: what the app lists, shows and edits.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::SignatureState;
use mm_core::MessageId;

/// An object id: SHA-256 over a statement's body bytes (design §3.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Oid(pub [u8; 32]);

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid(")?;
        for byte in &self.0[..6] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

/// A mailbox id: 16 bytes chosen by the home node (design §12.7).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct MailboxId(pub [u8; 16]);

/// A file attached to a message.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// The file's name, as shown.
    pub name: String,
    /// Its media type, such as `application/pdf`.
    pub mime: String,
    #[serde(with = "crate::store::serde_bytes")]
    pub data: Vec<u8>,
}

impl fmt::Debug for Attachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attachment")
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// Where one attachment of a message stands on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttachmentState {
    /// Held here: [`crate::Client::attachment`] returns it.
    Ready,
    /// Not fetched: the link to the home node is slow, so the file waits
    /// until the user asks for it ([`crate::Client::request_attachment`]),
    /// with its size shown first (design §14.1). So many of its encrypted
    /// chunks are already here, from a faster link or an earlier ask.
    OnRequest { chunks_held: u64, chunks: u64 },
    /// Being fetched from the home node, resumably; so many of its
    /// encrypted chunks are here.
    Fetching { chunks_held: u64, chunks: u64 },
    /// It cannot be fetched or opened; the text says why.
    Failed(String),
}

/// One attachment of a message, for the reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentSummary {
    /// Its position among the message's files.
    pub index: u32,
    pub name: String,
    pub mime: String,
    /// Plaintext bytes, as the sender states them.
    pub size: u64,
    /// The most bytes its fetch still takes over the link: its encrypted
    /// chunks not here yet, at their stated size. 0 once it is here. On a
    /// slow link this, not `size`, decides whether it waits for an ask.
    pub download_bytes: u64,
    pub state: AttachmentState,
    /// Why the last fetch did not finish, when it may still pass.
    pub note: Option<String>,
}

/// A message as the user wrote it, before sealing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Composed {
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    /// Plain UTF-8 text; the protocol carries no HTML (§11.2).
    pub body: String,
    /// The `oid` of the message this replies to.
    pub in_reply_to: Option<Oid>,
    /// Ask recipients' devices for a read receipt.
    pub read_receipt: bool,
    /// Certified read (design §11.5): a recipient's device cannot open the
    /// message until it has signed, and its home node has filed, a receipt
    /// saying that it opens it.
    #[serde(default)]
    pub certified_read: bool,
    /// Local time the user pressed Send, ms since the epoch.
    pub created_ms: u64,
    /// Files, sent encrypted in chunks (§11.6).
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

impl Composed {
    /// Every recipient, visible or not, without duplicates.
    pub fn all_recipients(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for addr in self.to.iter().chain(&self.cc).chain(&self.bcc) {
            if !out.contains(addr) {
                out.push(addr.clone());
            }
        }
        out
    }
}

/// Local id of a draft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DraftId(pub i64);

/// An unsent draft, as typed (addresses not yet checked).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Draft {
    pub id: Option<DraftId>,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    pub body: String,
    pub in_reply_to: Option<Oid>,
    pub read_receipt: bool,
    /// Ask for certified read (see [`Composed::certified_read`]).
    pub certified_read: bool,
    pub updated_ms: u64,
    pub attachments: Vec<Attachment>,
}

/// Where a message is listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Folder {
    Inbox,
    /// Sent mail the home node has taken.
    Sent,
    /// Mail still waiting on this computer.
    Outbox,
}

/// Where an outgoing message stands as a whole (design §12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxState {
    /// Some recipients' keys are not known yet; sealing waits for a lookup.
    AwaitingKeys { missing: Vec<String> },
    /// Signed and encrypted, stored locally, waiting for the home node.
    Sealed,
    /// The home node signed for every variant.
    Submitted,
    /// It cannot be sent; the reason is for the user.
    Failed(String),
}

/// One recipient's state, from the receipts the client holds (§12.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryState {
    /// Still on this computer.
    Waiting,
    /// The sender's own node signed for it.
    Sent,
    /// The recipient's node filed it.
    Accepted,
    /// That many of the recipient's devices signed for it.
    Delivered(u32),
    /// A device signed that it showed the message.
    Read,
    /// A device or node refused it; the text says why.
    Failed(String),
    /// Still on this computer, held up by something other than the link;
    /// the text says what (it is tried again with each sync).
    Held(String),
}

impl fmt::Display for DeliveryState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Waiting => f.write_str("waiting on this computer"),
            Self::Sent => f.write_str("sent"),
            Self::Accepted => f.write_str("accepted by their server"),
            Self::Delivered(1) => f.write_str("delivered to their device"),
            Self::Delivered(n) => write!(f, "delivered to {n} of their devices"),
            Self::Read => f.write_str("read"),
            Self::Failed(why) => write!(f, "failed: {why}"),
            Self::Held(why) => write!(f, "not sent yet: {why}"),
        }
    }
}

/// A recipient and their state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientStatus {
    pub address: String,
    pub state: DeliveryState,
    /// Receipts about this recipient that this device holds and does not
    /// count, each as a line for the user saying why (design v1.4 row 38).
    pub not_counted: Vec<String>,
}

/// The local id of a message on this device. Stable for the life of the
/// local database; unlike the content id it exists before sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalId(pub i64);

/// A row in a message list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageSummary {
    pub id: LocalId,
    /// The content id; `None` while the message waits for recipients' keys.
    pub msg_id: Option<MessageId>,
    pub folder: Folder,
    /// For received mail the sender; for sent mail the recipients.
    pub counterpart: String,
    pub subject: String,
    pub snippet: String,
    pub date_ms: u64,
    pub seen: bool,
    /// Received mail that is not open yet (its key is still to come, or it
    /// was rejected).
    pub locked: bool,
    pub signature: SignatureState,
    /// For sent mail: the least advanced recipient state.
    pub delivery: Option<DeliveryState>,
    /// How many files it carries (a long body sent as one is not counted).
    pub attachments: usize,
    /// Received mail that asked for certified read: where its open stands.
    pub certified: Option<Certified>,
}

/// Where a received certified-read message (design §11.5) stands on this
/// device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certified {
    /// Not opened. Opening it is the user's choice
    /// ([`crate::Client::open_certified`]): it signs a receipt for the
    /// sender saying that this device opens it, and needs the home node.
    Waiting,
    /// The user opened it and the receipt is signed; its key comes when
    /// the home node answers.
    Opening,
    /// Opened.
    Opened,
}

/// Everything the reader shows for one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageDetail {
    pub id: LocalId,
    pub msg_id: Option<MessageId>,
    /// The inner Message's `oid`, once opened (for replies).
    pub oid: Option<Oid>,
    pub folder: Folder,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub date_ms: u64,
    pub signature: SignatureState,
    /// Why a received message is not readable yet, if it is not.
    pub locked_reason: Option<String>,
    /// Received mail that asked for certified read: where its open stands.
    pub certified: Option<Certified>,
    /// A warning about an opened message, such as that the user's server
    /// sealed its key to an older certificate of this device after it had
    /// accepted a newer one (design §11.4).
    pub notice: Option<String>,
    /// For received mail this device refused: the status-3 reason code it
    /// sent (§11.5). The message is shown as unverified with that reason,
    /// never as authentic (§11.4 step 7).
    pub rejected_code: Option<u8>,
    pub read_receipt_requested: bool,
    pub read_receipt_sent: bool,
    /// For sent mail: one line per recipient.
    pub recipients: Vec<RecipientStatus>,
    /// For sent mail: receipts this device holds and does not count that
    /// name no one recipient, each as a line saying why (design v1.4 row
    /// 38). Those that name one are on its [`RecipientStatus`].
    pub not_counted: Vec<String>,
    pub outbox: Option<OutboxState>,
    /// For mail still on this computer: why it has not left yet, when
    /// something other than the link holds it.
    pub problem: Option<String>,
    /// The message's files.
    pub attachments: Vec<AttachmentSummary>,
    /// The body was long, so it travels like an attachment, and is not
    /// here yet: `body` is empty until it is.
    pub body_pending: bool,
    /// The long body, when it waits for the user's ask: it is larger than a
    /// slow link fetches unasked. [`crate::Client::request_attachment`]
    /// with its index fetches it.
    pub body_waits: Option<AttachmentSummary>,
}
