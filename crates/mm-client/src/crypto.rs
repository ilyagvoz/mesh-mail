//! The seam to `mm-crypto`: everything that seals, opens, signs or verifies.
//! The client core never touches keys or ciphertext itself; it stores what
//! this trait returns and calls it again when it needs to.
//!
//! What the client expects from an implementation is written on each
//! method. [`crate::testing::TestCrypto`] is an insecure stand-in with the
//! same behaviour, for tests and the demo.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::node::{DirectoryRecord, IncomingMail, OutgoingReceipt, SentCopy};
use crate::types::{Composed, MailboxId, Oid};
use mm_core::MessageId;

/// Hands out device statement counters (`dseq`). The client stores each
/// number as used, durably, before returning it (§18.2), so a crash may
/// skip numbers but never reuses one. Call it once per statement signed.
pub trait DeviceCounter {
    fn next_dseq(&mut self) -> Result<u64, CryptoError>;
}

/// The crypto layer failed for a reason other than a bad message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoError(pub String);

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CryptoError {}

/// A received message this device will not accept, with the signed
/// status-3 ReadReceipt to send in clear (§11.4, §11.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// Reason code 1–10 (§11.5).
    pub code: u8,
    /// The signed status-3 receipt.
    pub receipt: Vec<u8>,
    /// A short explanation for the user.
    pub detail: String,
}

/// Why an incoming message was not accepted or opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncomingError {
    /// The message itself is bad: reject it, and send the signed receipt.
    Rejected(Rejection),
    /// A local fault (for example the device counter could not be stored).
    /// Nothing was signed; the client tries again later.
    Local(CryptoError),
}

impl From<CryptoError> for IncomingError {
    fn from(e: CryptoError) -> Self {
        Self::Local(e)
    }
}

/// Whether a message's sender signature checked out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureState {
    /// Signature, DeviceCert, UserCert and current-UIK checks all passed.
    Verified,
    /// Not checked yet, or a certificate needed is not held offline yet
    /// (§12.7). The text says what is missing.
    Unverified(String),
    /// The checks failed; the message must not be trusted.
    Invalid(String),
}

impl fmt::Display for SignatureState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified => f.write_str("signature verified"),
            Self::Unverified(why) => write!(f, "signature not verified yet: {why}"),
            Self::Invalid(why) => write!(f, "signature invalid: {why}"),
        }
    }
}

/// One sealed variant of a message, ready for Submit (§11.3). A message
/// with Bcc recipients seals into several variants, each with its own
/// `msg_id` (§11.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedVariant {
    #[serde(with = "crate::store::serde_msg_id")]
    pub msg_id: MessageId,
    /// The recipients this variant is sealed to.
    pub recipients: Vec<(String, MailboxId)>,
    /// The Submission (op 23 request body), exactly as it will be sent.
    pub submission: Vec<u8>,
    /// Encrypted blobs the node must hold before it accepts the
    /// submission: a body over `inline_body_max` (§11.6 item 7), attachments,
    /// or a long `dests` list (§11.3 step 10). Uploaded first, resumably.
    pub blobs: Vec<SealedBlob>,
}

/// An encrypted, chunked blob, identified by its Merkle root (§11.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    pub root: [u8; 32],
    /// The whole encrypted blob; the transport splits it into ChunkPut
    /// pieces and resumes at byte offsets.
    pub data: Vec<u8>,
}

/// A message opened and checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedMessage {
    /// The inner Message statement's `oid`.
    pub oid: Oid,
    /// The Message's `uid` (key 16): the same in every Bcc variant of one
    /// message, so a sender's devices can group them.
    pub uid: [u8; 16],
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    /// Every recipient named in `to`, `cc` and `bcc`, with the mailbox id
    /// from its UserRef (§11.1), so receipts can be matched to addresses.
    pub mailboxes: Vec<(String, MailboxId)>,
    pub subject: String,
    /// The `text/plain` part.
    pub body: String,
    /// Sender's clock at sending, ms.
    pub date_ms: u64,
    pub in_reply_to: Option<Oid>,
    pub read_receipt_requested: bool,
    pub signature: SignatureState,
}

/// What a verified statement says about one of the user's messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatementKind {
    /// The Submit (t = 47) one of this user's devices signed, as the origin
    /// filed it in the sender's log (design v1.4 row 5).
    Submit,
    /// SubmissionReceipt (t = 33).
    Submission,
    /// AcceptReceipt (t = 35).
    Accept,
    /// DeliveryReceipt (t = 36).
    Delivery,
    /// ReleaseReceipt (t = 37).
    Release,
    /// ReadReceipt status 1 (from a capsule) or 2 (certified open).
    Read,
    /// ReadReceipt status 3, with its reason code.
    Rejected { code: u8 },
    /// ReadReceipt status 4.
    Declined,
    /// Bounce (t = 40), with its reason.
    Bounce { reason: u8 },
}

/// A verified statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementInfo {
    #[serde(with = "crate::store::serde_msg_id")]
    pub msg_id: MessageId,
    pub kind: StatementKind,
    pub oid: Oid,
    /// The recipient mailbox it is about, where the statement names one.
    pub mailbox: Option<MailboxId>,
    /// The signing device's key id, for device statements.
    pub device: Option<[u8; 32]>,
    /// When it was signed or stamped, ms (from the Stamp if there is one).
    pub at_ms: u64,
}

/// Sealing, opening, signing and verifying for one device.
///
/// An implementation holds this device's keys (from the OS keychain) and
/// the mesh trust state it needs. Methods that sign take a
/// [`DeviceCounter`] and call it once per statement.
pub trait MailCrypto: Send {
    /// Signs and seals a message for its recipients (§11.3 steps 1–9):
    /// one variant, plus one per Bcc recipient. `keys` holds a
    /// [`DirectoryRecord`] for every recipient. Fails only on a local
    /// fault; a recipient whose keys are unusable is an error naming them.
    fn seal(
        &self,
        message: &Composed,
        keys: &[DirectoryRecord],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<SealedVariant>, CryptoError>;

    /// The device-side checks before delivery (§11.4): the entry verifies,
    /// K1 opens. On success returns this device's signed DeliveryReceipt;
    /// otherwise [`IncomingError::Rejected`] with a code from 1–3. A local
    /// fault (no counter value, no key store) is [`IncomingError::Local`],
    /// never a rejection.
    fn check_incoming(
        &self,
        mail: &IncomingMail,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, IncomingError>;

    /// Opens a message once the home node granted its key (§11.4), and
    /// checks the sender's signature and certificates. `delivery_receipt`
    /// is the one [`check_incoming`](Self::check_incoming) returned for this
    /// mail: the grant must answer its nonce (code 4 otherwise). A failed check
    /// after delivery is [`IncomingError::Rejected`] with a code from 4–10.
    fn open_incoming(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError>;

    /// Opens the self copy of a message this user sent (§11.3 step 7).
    fn open_sent_copy(&self, copy: &SentCopy) -> Result<OpenedMessage, CryptoError>;

    /// Signs a status-1 ReadReceipt for a displayed message and seals it
    /// for the sender (§11.5). `mail` is the entry the message came in;
    /// `delivery_receipt` is this device's, whose oid the receipt names.
    fn read_receipt(
        &self,
        mail: &IncomingMail,
        opened: &OpenedMessage,
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OutgoingReceipt, CryptoError>;

    /// Verifies a statement filed in this user's log, and its Stamp.
    fn verify_statement(
        &self,
        statement: &[u8],
        stamp: Option<&[u8]>,
    ) -> Result<StatementInfo, CryptoError>;

    /// Opens a read-receipt capsule for one of this user's sent messages
    /// and verifies the receipt and its Stamp (§11.5).
    fn open_capsule(
        &self,
        msg_id: &MessageId,
        capsule: &[u8],
        stamp: &[u8],
    ) -> Result<StatementInfo, CryptoError>;

    /// Signs a DeviceAck up to `seq` (§12.2).
    fn device_ack(
        &self,
        upto_seq: u64,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError>;
}
