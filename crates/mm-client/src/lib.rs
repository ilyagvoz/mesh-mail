//! The client core every Mesh Mail app builds on (design §12, §18.2).
//!
//! A [`Client`] keeps the user's whole mailbox in an encrypted local database
//! (SQLCipher, with an FTS5 full-text index), so reading, composing and
//! searching never need the network. Outgoing mail waits in a durable outbox
//! and goes to the home node when a link is up, retrying with growing,
//! randomised waits, and never twice: every message is sealed once, its
//! content id fixed and stored before the first attempt, and resent byte for
//! byte until the node's receipt is stored.
//!
//! The client talks to the outside world through two seams, so it can be
//! built and tested before the rest of the mesh exists:
//!
//! - [`HomeNode`]: the device-to-node operations of design §8.5 (pull with a
//!   cursor, submit, release, certified open, send receipt, lookup, ack). `mm-net` will
//!   implement it over QUIC; [`testing::FakeNode`] implements it in memory.
//! - [`MailCrypto`]: sealing, opening, signing and verifying (design §11).
//!   `mm-crypto` will implement it; [`testing::TestCrypto`] is a
//!   deliberately insecure stand-in for tests and the demo.
//!
//! Every time and random number comes in through [`Clock`] and [`Rng`]
//! (design §19.1).

mod address;
mod backoff;
mod client;
mod clock;
mod crypto;
mod error;
mod node;
mod params;
mod search;
mod store;
mod types;
mod vault;

pub mod testing;

pub use address::{AddressError, normalize_address, parse_address_list};
pub use backoff::Backoff;
pub use client::{
    CertState, Client, ClientParts, Connectivity, SentVariant, StoredReceipt, SyncReport,
};
pub use clock::{Clock, OsRng, Rng, SystemClock};
pub use crypto::{
    BlobRef, CountedStatements, CryptoError, DeviceCounter, GrantCert, IncomingError, MailCrypto,
    NoStatements, NotCounted, OpenedAttachment, OpenedMessage, OwnCert, Rejection, SealedBlob,
    SealedVariant, SignatureState, StatementInfo, StatementKind, chunk_id, merkle_root,
};
pub use error::ClientError;
pub use mm_core::MessageId;
pub use node::{
    ChunkPiece, DirectoryRecord, EntryBody, HomeNode, IncomingMail, LinkSpeed, LogEntry,
    ManifestPage, NodeError, OutgoingReceipt, PullPage, PullRequest, ReleaseOutcome, SentCopy,
    SyncState,
};
pub use params::Params;
pub use types::{
    Attachment, AttachmentState, AttachmentSummary, Certified, Composed, DeliveryState, Draft,
    DraftId, Folder, LocalId, MailboxId, MessageDetail, MessageSummary, Oid, OutboxState,
    RecipientStatus,
};
pub use vault::{DbKey, FileVault, KeyVault, MemoryVault, VaultError};
