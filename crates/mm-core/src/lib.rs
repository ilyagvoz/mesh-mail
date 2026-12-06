//! Core types shared by every Mesh Mail component.
//!
//! - [`cbor`]: the strict, deterministic CBOR codec every protocol object
//!   uses (design §3.1).
//! - [`ids`]: key ids, object ids, message ids and how ids are shown (§3.4).
//! - [`object`]: the type registry, the common header and signed objects
//!   (§3.2–§3.5).
//! - [`types`]: the mail, identity and receipt objects with their exact
//!   wire forms (§8.2, §11, §12).
//! - [`params`]: the mesh-wide parameter registry and size limits (§16).
//!
//! [`message`] and [`store`] are the earlier placeholder shapes that the
//! node and client still build against; they are left as they were.

pub mod cbor;
pub mod ids;
pub mod message;
pub mod object;
pub mod params;
pub mod store;
pub mod types;

pub use ids::{Kid, MailboxId, MeshId, NodeId, Oid};
pub use message::{Address, AddressError, Envelope, MessageId};
pub use object::{Body, FormatError, Header, ObjectType, Seq, SignedObject, Statement};
pub use params::Limits;
pub use store::{MemoryStore, MessageStore, StoreError};
