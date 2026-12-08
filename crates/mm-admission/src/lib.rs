//! Allied-node admission for Mesh Mail (design `protocol.md` v1.2, §6, §7.1
//! to §7.3 and §8.3).
//!
//! Only allied nodes join the mesh. The stewards' threshold root signs the
//! Charter and certifies operators; a new node's certificate, signed by its
//! operator, counts once a quorum of certified operators has endorsed it;
//! revocations and suspensions spread as mesh state; and every connection
//! is authenticated before anything flows, so a foreign node is refused
//! with close code 0x10 and learns nothing, not even which node it reached.
//!
//! - [`object`]: the trust objects and their structural rules.
//! - [`trust`]: the trust set and the deterministic allied rule, with the
//!   provenance trail of who vouched for a node.
//! - [`auth`]: session authentication as a transport-free state machine,
//!   and the refusal rules.
//! - [`net`]: [`net::AlliedAuthenticator`], the `mm_net::Authenticator`
//!   that runs [`auth`] on every QUIC connection.
//! - [`kit`]: join kits and node bootstrap files.
//! - [`beacon`]: LAN beacon tags and the discovery key.
//! - [`root`]: the FROST threshold mesh root.
//! - [`mint`]: making statements (the stewards' and operators' tools).
//! - [`cbor`], [`ids`], [`sig`]: strict CBOR, identifiers and strict
//!   Ed25519, kept here until the crypto core merges (see the crate README).

// The unit tests of the keep plan build their meshes with the integration
// tests' helpers (`tests/common`), which name this crate by its name.
#[cfg(test)]
extern crate self as mm_admission;

pub mod auth;
pub mod beacon;
pub mod cbor;
pub mod error;
pub mod ids;
pub mod kit;
pub mod mint;
pub mod net;
pub mod object;
pub mod params;
pub mod rng;
pub mod root;
pub mod sig;
pub mod trust;

pub use auth::{Admitted, Creds, DialTarget, HandshakeKey, Initiator, Refusal, Responder};
pub use error::{Error, Result};
pub use ids::{Kid, MeshId, NodeId, Oid};
pub use kit::{JoinKit, NodeBootstrap};
pub use object::SignedObject;
pub use trust::{ClockState, Inserted, NodeStatus, Provenance, TrustSet};
