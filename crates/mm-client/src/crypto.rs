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
    /// The sender's address as its verified certificates give it, when the
    /// message decrypted and its certificates and signature verified, so
    /// that only its `from` (code 8) or its recipients (code 10) failed.
    /// The device shows the message as from this address, unverified,
    /// never from the Message's own `from` text (§11.4 checks 5 and 7).
    pub sender: Option<String>,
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
    /// The home node of each recipient, by address. Mailbox ids are unique
    /// only per node, so the client keys what it keeps per recipient by
    /// (home node, mailbox), never by the mailbox alone (design v1.4 row 34
    /// (a)).
    #[serde(default)]
    pub homes: Vec<(String, [u8; 32])>,
    /// The Submission (op 23 request body), exactly as it will be sent.
    pub submission: Vec<u8>,
    /// Encrypted blobs the node must hold before it accepts the
    /// submission: a body over `inline_body_max` (§11.6 item 7), attachments,
    /// or a long `dests` list (§11.3 step 10). Uploaded first, resumably.
    pub blobs: Vec<SealedBlob>,
}

/// An encrypted, chunked blob, identified by its Merkle root (§11.6).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    pub root: [u8; 32],
    /// Plaintext bytes per chunk; each encrypted chunk but the last is
    /// this plus the 16-byte tag.
    pub chunk_size: u64,
    /// The encrypted chunks, in order. Their ids are the manifest; the
    /// transport sends them as ChunkPut pieces and resumes at byte offsets.
    #[serde(with = "crate::store::serde_bytes_list")]
    pub chunks: Vec<Vec<u8>>,
}

impl fmt::Debug for SealedBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedBlob")
            .field("root", &self.root[..4].to_vec())
            .field("chunk_size", &self.chunk_size)
            .field("chunks", &self.chunks.len())
            .finish()
    }
}

impl SealedBlob {
    /// The chunk ids: the blob's manifest.
    pub fn manifest(&self) -> Vec<[u8; 32]> {
        self.chunks.iter().map(|c| chunk_id(c)).collect()
    }
}

/// What nodes see of a chunked blob: its root, chunk count and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub root: [u8; 32],
    pub count: u64,
    pub chunk_size: u64,
}

/// `SHA-256("MM1-CHK" ‖ 0x00 ‖ chunk)`: an encrypted chunk's id (§11.6).
pub fn chunk_id(chunk: &[u8]) -> [u8; 32] {
    mm_core::ids::chunk_id(chunk).0
}

/// The RFC 9162 Merkle tree hash of a manifest (§11.6 item 3).
pub fn merkle_root(ids: &[[u8; 32]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    match ids.len() {
        0 => Sha256::digest([]).into(),
        1 => {
            let mut h = Sha256::new();
            h.update([0x00]);
            h.update(ids[0]);
            h.finalize().into()
        }
        n => {
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            let mut h = Sha256::new();
            h.update([0x01]);
            h.update(merkle_root(&ids[..k]));
            h.update(merkle_root(&ids[k..]));
            h.finalize().into()
        }
    }
}

/// One file of an opened message (or its long body), and what this
/// device needs to fetch and open it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedAttachment {
    pub name: String,
    pub mime: String,
    /// Plaintext bytes, as the sender signed.
    pub size: u64,
    /// The body, sent as `message/x-mm1-body` because it was long.
    pub long_body: bool,
    pub blob: BlobRef,
    /// The reference [`MailCrypto::open_attachment`] takes. It holds the
    /// file's key.
    #[serde(with = "crate::store::serde_bytes")]
    pub reference: Vec<u8>,
}

impl fmt::Debug for OpenedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedAttachment")
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .field("long_body", &self.long_body)
            .field("blob", &self.blob)
            .finish_non_exhaustive()
    }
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
    /// The home node of every recipient in `mailboxes`, by address, from
    /// the same UserRef: receipts are matched by (home node, mailbox)
    /// (design v1.4 row 34 (a)). Empty in messages stored before.
    #[serde(default)]
    pub homes: Vec<(String, [u8; 32])>,
    pub subject: String,
    /// The `text/plain` part.
    pub body: String,
    /// Sender's clock at sending, ms.
    pub date_ms: u64,
    pub in_reply_to: Option<Oid>,
    pub read_receipt_requested: bool,
    pub signature: SignatureState,
    /// The `oid` of the sender's DeviceCert the Message carried, where the
    /// crypto layer reads it.
    #[serde(default)]
    pub sender_cert: Option<Oid>,
    /// Its files, and its body when that was sent as a file.
    #[serde(default)]
    pub attachments: Vec<OpenedAttachment>,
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
    /// ReadReceipt status 1 (from a capsule).
    Read,
    /// ReadReceipt status 2: a recipient's device opens a certified
    /// message (design §11.5), sent in clear.
    CertifiedOpen,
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
    /// That mailbox's home node: the node that signed for it, or the home
    /// of the device that did. Mailbox ids are unique only per node, so a
    /// statement counts for the recipient with both (design v1.4 row 34
    /// (a)).
    #[serde(default)]
    pub home: Option<[u8; 32]>,
    /// The signing device's key id, for device statements.
    pub device: Option<[u8; 32]>,
    /// When it was signed or stamped, ms (from the Stamp if there is one).
    pub at_ms: u64,
}

/// A statement this device does not count, and why (design v1.4 row 38).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotCounted {
    /// The message it names, if it reads that far (not checked).
    pub msg_id: Option<MessageId>,
    /// What it claims to be (not checked).
    pub kind: Option<StatementKind>,
    /// The recipient it was settled to, by its mailbox and `home`: set,
    /// both, only once the statement agrees with what fixes its recipient
    /// (for a device's statement, the acceptance it names; for a server's,
    /// its own signature). An unchecked claim is never put here, so a note
    /// about it goes under the message, not on anyone's line (design v1.4
    /// row 38).
    pub mailbox: Option<MailboxId>,
    /// That recipient's home node; see `mailbox`.
    pub home: Option<[u8; 32]>,
    /// It may count later: something it needs has not reached this device
    /// yet (its signer's record, or the statement it names). The client
    /// checks it again when the directory or the statements it counts
    /// change. `false`: it never counts (a bad signature, a malformed body).
    pub waits: bool,
    /// Why, in words for the user.
    pub why: String,
}

impl NotCounted {
    /// One that never counts, for `why`.
    pub fn refused(why: impl Into<String>) -> Self {
        Self {
            msg_id: None,
            kind: None,
            mailbox: None,
            home: None,
            waits: false,
            why: why.into(),
        }
    }

    /// One that may count later, for `why`.
    pub fn waiting(why: impl Into<String>) -> Self {
        Self {
            waits: true,
            ..Self::refused(why)
        }
    }
}

impl From<CryptoError> for NotCounted {
    fn from(e: CryptoError) -> Self {
        Self::refused(e.0)
    }
}

impl fmt::Display for NotCounted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

/// The statements this device already counts, by `oid` (design v1.4 row
/// 38). A device's receipt is settled by the one it names: a
/// DeliveryReceipt (and a rejection before delivery) by its AcceptReceipt,
/// whose signer is the recipient's home node; a ReadReceipt by its
/// signer's DeliveryReceipt. A Bounce is settled by the sender's own
/// Submit and its server's SubmissionReceipt, which say which Envelope
/// went to which node (design §11.3 step 7, §11.7).
pub trait CountedStatements {
    /// The bytes of a statement this device counts, as it was signed.
    fn statement(&self, oid: &Oid) -> Option<Vec<u8>>;

    /// The SubmissionReceipts this device counts for `msg_id`, as signed.
    /// It may hand back other statements too: the caller picks.
    fn submission_receipts(&self, msg_id: &MessageId) -> Vec<Vec<u8>> {
        let _ = msg_id;
        Vec::new()
    }

    /// The Submits of `msg_id` this device holds but does not count (its
    /// signing device is not, or no longer, in the user's record). The
    /// SubmissionReceipt that names one's `oid` vouches for its contents.
    fn held_submits(&self, msg_id: &MessageId) -> Vec<Vec<u8>> {
        let _ = msg_id;
        Vec::new()
    }
}

/// No statement counted yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStatements;

impl CountedStatements for NoStatements {
    fn statement(&self, _oid: &Oid) -> Option<Vec<u8>> {
        None
    }
}

impl CountedStatements for std::collections::BTreeMap<Oid, Vec<u8>> {
    fn statement(&self, oid: &Oid) -> Option<Vec<u8>> {
        self.get(oid).cloned()
    }

    /// Every statement held: the caller picks the receipts.
    fn submission_receipts(&self, _msg_id: &MessageId) -> Vec<Vec<u8>> {
        self.values().cloned().collect()
    }
}

/// One of this device's own DeviceCerts made by a renewal (design §11.4,
/// "Which certificate a release uses"), with the private key of the KEM
/// key it carries. The client keeps it in its encrypted database and hands
/// it back to the crypto layer at every start.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnCert {
    pub oid: Oid,
    /// The certificate as signed (a SignedObject).
    pub cert: Vec<u8>,
    /// The KEM private key, as the crypto layer encodes it.
    pub secret: Vec<u8>,
    /// Its header `hlc`: with `not_before` and the `oid`, what "newest"
    /// goes by.
    pub hlc: u64,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
}

impl fmt::Debug for OwnCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnCert")
            .field("oid", &self.oid)
            .field("hlc", &self.hlc)
            .finish_non_exhaustive()
    }
}

impl OwnCert {
    /// The order "newest" goes by (design §11.4): header `hlc`, then
    /// `not_before`, then `oid`.
    pub fn rank(&self) -> (u64, u64, [u8; 32]) {
        (self.hlc, self.not_before_ms, self.oid.0)
    }
}

/// The certificate a grant was sealed to (its ReleaseReceipt's key 23,
/// design v1.4 row 31), and when the node signed that release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantCert {
    pub cert: Oid,
    pub hlc: u64,
    pub not_before_ms: u64,
    /// The ReleaseReceipt's `hlc`, in milliseconds.
    pub release_ms: u64,
}

impl GrantCert {
    pub fn rank(&self) -> (u64, u64, [u8; 32]) {
        (self.hlc, self.not_before_ms, self.cert.0)
    }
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

    /// Verifies a statement filed in this user's log, and its Stamp. A
    /// device's receipt counts only for the recipient it names, through
    /// the statement it names among `counted` (design v1.4 row 38).
    fn verify_statement(
        &self,
        statement: &[u8],
        stamp: Option<&[u8]>,
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted>;

    /// Opens a read-receipt capsule for one of this user's sent messages
    /// and verifies the receipt and its Stamp (§11.5), as
    /// [`verify_statement`](Self::verify_statement) does.
    fn open_capsule(
        &self,
        msg_id: &MessageId,
        capsule: &[u8],
        stamp: &[u8],
        counted: &dyn CountedStatements,
    ) -> Result<StatementInfo, NotCounted>;

    /// A number that changes whenever what this device knows of the
    /// directory changes. The client then checks again the receipts that
    /// wait for it (design v1.4 row 38).
    fn directory_generation(&self) -> u64 {
        0
    }

    /// Opens one attachment from its encrypted chunks, in order: checks
    /// them against the reference's root, decrypts, and checks the size
    /// the sender signed. `reference` is an [`OpenedAttachment`]'s.
    fn open_attachment(&self, reference: &[u8], chunks: &[Vec<u8>])
    -> Result<Vec<u8>, CryptoError>;

    /// Signs a DeviceAck up to `seq` (§12.2).
    fn device_ack(
        &self,
        upto_seq: u64,
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError>;

    /// Renews this device's DeviceCert with a fresh KEM key (design §11.4),
    /// keeping its signing key. The new certificate's `not_before` is no
    /// later than `now_ms`, at most `cert_skew_tolerance` earlier, and
    /// never before the older certificate's. The crypto layer takes the
    /// new key at once; the client stores it and publishes the certificate.
    fn renew_device(&self, now_ms: u64) -> Result<OwnCert, CryptoError> {
        let _ = now_ms;
        Err(CryptoError(
            "this device cannot renew its certificate".into(),
        ))
    }

    /// Hands back certificates of this device's own, with their keys, that
    /// the client stored (at start, and after a renewal). Grants sealed to
    /// any of them open.
    fn add_own_certs(&self, certs: &[OwnCert]) {
        let _ = certs;
    }

    /// Hands back, at start, the directory records the client stored for
    /// the people this device has mailed. A device that keeps only the
    /// records it needs (design §12.9) checks receipts against them, so it
    /// still knows its recipients' devices after a restart.
    fn keep_records(&self, records: &[DirectoryRecord]) {
        let _ = records;
    }

    /// The `oid` of the certificate this device enrolled with.
    fn enrolled_cert(&self) -> Option<Oid> {
        None
    }

    /// Names the own certificate new mail carries: the newest the home
    /// node has accepted (`None`: the enrolment one). A renewal still
    /// waiting for the node's answer is not used, since recipients judge
    /// it by the node's clock, not this device's.
    fn send_with_cert(&self, cert: Option<Oid>) {
        let _ = cert;
    }

    /// Checks the K2 grant of a certified-read message (§11.4 decryption
    /// step 1) when it comes, before the user is asked to open it: a grant
    /// that does not match is rejected at once (code 4), and nobody signs
    /// for a message that could not open. `delivery_receipt` is the one
    /// [`check_incoming`](Self::check_incoming) returned.
    fn check_certified(
        &self,
        mail: &IncomingMail,
        grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<(), IncomingError> {
        let _ = (mail, grant, delivery_receipt, counter);
        Err(IncomingError::Local(CryptoError(
            "this device cannot open certified mail".into(),
        )))
    }

    /// Signs the status-2 ReadReceipt for a certified-read message (§11.5
    /// step 2): this device opens it. Key 18 names `delivery_receipt`, the
    /// DeliveryReceipt its K2 was released against. The receipt is
    /// non-repudiable: the client calls this only when the user opens the
    /// message, and stores the result before it is sent.
    fn certified_open(
        &self,
        mail: &IncomingMail,
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = (mail, delivery_receipt, counter);
        Err(CryptoError("this device cannot open certified mail".into()))
    }

    /// Opens a certified-read message with both grants (§11.5 step 2): K2
    /// against `delivery_receipt`, K3 against `read_receipt` (the status-2
    /// receipt [`certified_open`](Self::certified_open) signed) and sealed
    /// to the certificate the K2 grant names. Failures are as for
    /// [`open_incoming`](Self::open_incoming); a K3 that does not match is
    /// code 4.
    fn open_certified(
        &self,
        mail: &IncomingMail,
        k2_grant: &[u8],
        read_receipt: &[u8],
        k3_grant: &[u8],
        delivery_receipt: &[u8],
        counter: &mut dyn DeviceCounter,
    ) -> Result<OpenedMessage, IncomingError> {
        let _ = (
            mail,
            k2_grant,
            read_receipt,
            k3_grant,
            delivery_receipt,
            counter,
        );
        Err(IncomingError::Local(CryptoError(
            "this device cannot open certified mail".into(),
        )))
    }

    /// The certificate a grant was sealed to, read from the ReleaseReceipt
    /// it carries (no check: [`open_incoming`](Self::open_incoming) checks).
    fn grant_cert(&self, grant: &[u8]) -> Option<GrantCert> {
        let _ = grant;
        None
    }
}
