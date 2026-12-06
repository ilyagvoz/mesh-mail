//! Core types shared by every Mesh Mail component: message identifiers,
//! addresses, envelopes and the storage traits nodes and clients implement.
//!
//! This crate is a placeholder skeleton. The wire format and storage design
//! are decided in later tasks; the shapes here exist so that the other crates
//! have something real to compile and test against.

pub mod message;
pub mod store;

pub use message::{Address, AddressError, Envelope, MessageId};
pub use store::{MemoryStore, MessageStore, StoreError};
