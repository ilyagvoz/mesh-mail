//! Message identifiers, addresses and envelopes.

use std::fmt;

/// A content-derived, globally unique message identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub [u8; 32]);

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageId({self})")
    }
}

/// A mailbox address of the form `user@node`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address {
    user: String,
    node: String,
}

/// Why a string is not a valid [`Address`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    /// The string has no `@`, more than one, or an empty side.
    Malformed,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("address must look like user@node"),
        }
    }
}

impl std::error::Error for AddressError {}

impl Address {
    /// Parses `user@node`.
    pub fn parse(s: &str) -> Result<Self, AddressError> {
        let (user, node) = s.split_once('@').ok_or(AddressError::Malformed)?;
        if user.is_empty() || node.is_empty() || node.contains('@') {
            return Err(AddressError::Malformed);
        }
        Ok(Self {
            user: user.to_owned(),
            node: node.to_owned(),
        })
    }

    /// The mailbox name on its home node.
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The home node that holds this mailbox.
    pub fn node(&self) -> &str {
        &self.node
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.user, self.node)
    }
}

/// A message as it travels through the mesh. The body is opaque here:
/// end-to-end encryption happens in `mm-crypto` before it reaches an envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub id: MessageId,
    pub from: Address,
    pub to: Vec<Address>,
    /// Sender's clock, milliseconds since the Unix epoch.
    pub created_at_ms: u64,
    pub body: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_round_trips() {
        let addr = Address::parse("alice@node-a").unwrap();
        assert_eq!(addr.user(), "alice");
        assert_eq!(addr.node(), "node-a");
        assert_eq!(addr.to_string(), "alice@node-a");
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        for bad in ["", "alice", "@node", "alice@", "a@b@c"] {
            assert_eq!(Address::parse(bad), Err(AddressError::Malformed), "{bad}");
        }
    }

    #[test]
    fn message_id_displays_as_hex() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0xab;
        bytes[31] = 0x01;
        let id = MessageId(bytes).to_string();
        assert_eq!(id.len(), 64);
        assert!(id.starts_with("ab"));
        assert!(id.ends_with("01"));
    }
}
