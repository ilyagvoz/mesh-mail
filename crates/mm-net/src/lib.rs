//! Transport between Mesh Mail nodes and clients (design §8, §14.1).
//!
//! - [`session`]: QUIC endpoints (`quinn` with `rustls`), authenticated
//!   sessions, and the request/response pattern of §8.5.
//! - [`auth`]: the seam where mutual node authentication plugs in, with a
//!   test-only shared-secret stand-in until allied-node certificates land.
//! - [`link`]: link classes and the QUIC settings for each, including the
//!   keep-alive and idle timeout that decide how fast a dead link is
//!   noticed.
//! - [`frame`], [`cbor`], [`varint`], [`rpc`]: frames, the strict CBOR they
//!   carry, operation numbers and status codes.
//! - [`rate`]: timing a peer's answers to estimate its link's rate
//!   (§14.6).
//! - [`backoff`]: per-peer reconnection backoff with full jitter, and the
//!   node-wide dial token bucket (§8.7).

pub mod auth;
pub mod backoff;
pub mod cbor;
pub mod frame;
pub mod link;
pub mod rate;
pub mod rng;
pub mod rpc;
pub mod session;
pub mod tls;
pub mod varint;

use std::fmt;

pub use auth::{Authenticated, Authenticator, Responded, SharedSecretTrust, read_to_fin};
pub use cbor::Value;
pub use link::{LinkClass, LinkEstimate, LinkOverrides, LinkSettings};
pub use rpc::{Request, Response};
pub use session::{EndpointSettings, Hold, IncomingRequest, Redial, Session, Transport};

/// Default ALPN, the Charter's `alpn` default (design §8.1).
pub const ALPN: &[u8] = b"mm1";

/// The protocol devices speak to their home node (design §8.5 device
/// operations), on the same port as [`ALPN`].
pub const DEVICE_ALPN: &[u8] = b"mm1-device";

/// Default UDP port of a node's QUIC listener (design §16.2).
pub const DEFAULT_PORT: u16 = 47700;

/// Stable identity of a node or client on the mesh: the key id of its
/// identity key (design §3.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 32]);

/// A node's identity.
pub type NodeId = PeerId;

impl PeerId {
    /// A stable id derived from a name, for tests and the test-only trust
    /// setting: `SHA-256("MM1-TEST-NODE" ‖ 0x00 ‖ name)`. Real node ids are
    /// key ids of identity keys.
    pub fn for_test_name(name: &str) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"MM1-TEST-NODE\0");
        h.update(name.as_bytes());
        Self(h.finalize().into())
    }

    /// All 32 bytes in lowercase hex.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Display for PeerId {
    /// Short form for logs: the first 8 bytes in hex.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_is_the_charter_default() {
        assert_eq!(ALPN, b"mm1");
    }

    #[test]
    fn peer_id_short_form() {
        let id = PeerId([0x5a; 32]);
        assert_eq!(id.to_string(), "5a5a5a5a5a5a5a5a");
        assert_eq!(id.to_hex().len(), 64);
    }

    #[test]
    fn test_ids_are_stable_and_distinct() {
        assert_eq!(PeerId::for_test_name("s1"), PeerId::for_test_name("s1"));
        assert_ne!(PeerId::for_test_name("s1"), PeerId::for_test_name("s2"));
    }
}
