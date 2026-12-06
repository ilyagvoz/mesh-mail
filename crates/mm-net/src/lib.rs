//! Transport and discovery between Mesh Mail nodes and clients.
//!
//! Placeholder skeleton: the QUIC transport (and admission of new nodes)
//! lands in a later task. This crate fixes the protocol identifier and the
//! peer identity type so the node and test harness can refer to them.

use std::fmt;

/// ALPN protocol identifier negotiated on every QUIC connection.
/// Bump the version suffix on any incompatible wire change.
pub const ALPN: &[u8] = b"mesh-mail/0";

/// Stable identity of a node or client on the mesh.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 32]);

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
    fn alpn_is_versioned() {
        assert!(ALPN.starts_with(b"mesh-mail/"));
    }

    #[test]
    fn peer_id_short_form() {
        let id = PeerId([0x5a; 32]);
        assert_eq!(id.to_string(), "5a5a5a5a5a5a5a5a");
    }
}
