//! Keys, end-to-end encryption, signatures and signed receipts.
//!
//! Placeholder skeleton: the algorithms and key formats are chosen in a later
//! task. The traits here mark the seams other crates will call through.

use std::fmt;
use std::str::FromStr;

/// Identifies a public key (for example, a hash of it).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct KeyId(pub [u8; 32]);

/// A detached signature over some bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signature(pub Vec<u8>);

/// Something that can sign on behalf of a key.
pub trait Signer {
    fn key_id(&self) -> KeyId;
    fn sign(&self, message: &[u8]) -> Signature;
}

/// Something that can check a signature made by a given key.
pub trait Verifier {
    fn verify(&self, key: &KeyId, message: &[u8], signature: &Signature) -> bool;
}

/// The signed receipts a message can collect on its way.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ReceiptKind {
    /// The sender's node accepted the message for delivery.
    Sent,
    /// The recipient's node stored the message.
    Delivered,
    /// The recipient opened the message.
    Read,
}

impl ReceiptKind {
    pub const ALL: [Self; 3] = [Self::Sent, Self::Delivered, Self::Read];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Read => "read",
        }
    }
}

impl fmt::Display for ReceiptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The string is not a known receipt kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownReceiptKind;

impl fmt::Display for UnknownReceiptKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown receipt kind")
    }
}

impl std::error::Error for UnknownReceiptKind {}

impl FromStr for ReceiptKind {
    type Err = UnknownReceiptKind;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == s)
            .ok_or(UnknownReceiptKind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_kinds_round_trip() {
        for kind in ReceiptKind::ALL {
            assert_eq!(kind.to_string().parse::<ReceiptKind>(), Ok(kind));
        }
        assert_eq!("bounced".parse::<ReceiptKind>(), Err(UnknownReceiptKind));
    }
}
