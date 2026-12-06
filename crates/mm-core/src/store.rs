//! Storage traits for messages, with an in-memory implementation for tests.

use std::collections::BTreeMap;
use std::fmt;

use crate::message::{Envelope, MessageId};

/// Errors a [`MessageStore`] can report.
#[derive(Debug)]
pub enum StoreError {
    /// The backing storage failed.
    Backend(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(reason) => write!(f, "storage backend failed: {reason}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Durable message storage. Writes are idempotent by [`MessageId`], so a
/// message that arrives twice after a reconnect is stored once.
pub trait MessageStore {
    /// Stores an envelope. Returns `true` if it was new, `false` if a message
    /// with the same id was already stored.
    fn put(&mut self, envelope: Envelope) -> Result<bool, StoreError>;

    /// Looks up a message by id.
    fn get(&self, id: &MessageId) -> Result<Option<Envelope>, StoreError>;

    /// Ids of every stored message, in id order.
    fn ids(&self) -> Result<Vec<MessageId>, StoreError>;
}

/// A non-durable [`MessageStore`] for tests and early prototypes.
#[derive(Debug, Default)]
pub struct MemoryStore {
    messages: BTreeMap<MessageId, Envelope>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

impl MessageStore for MemoryStore {
    fn put(&mut self, envelope: Envelope) -> Result<bool, StoreError> {
        if self.messages.contains_key(&envelope.id) {
            return Ok(false);
        }
        self.messages.insert(envelope.id, envelope);
        Ok(true)
    }

    fn get(&self, id: &MessageId) -> Result<Option<Envelope>, StoreError> {
        Ok(self.messages.get(id).cloned())
    }

    fn ids(&self) -> Result<Vec<MessageId>, StoreError> {
        Ok(self.messages.keys().copied().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::Address;

    fn envelope(seed: u8) -> Envelope {
        Envelope {
            id: MessageId([seed; 32]),
            from: Address::parse("alice@node-a").unwrap(),
            to: vec![Address::parse("bob@node-b").unwrap()],
            created_at_ms: 1_700_000_000_000,
            body: b"ciphertext".to_vec(),
        }
    }

    #[test]
    fn put_is_idempotent_by_id() {
        let mut store = MemoryStore::new();
        assert!(store.put(envelope(1)).unwrap());
        assert!(!store.put(envelope(1)).unwrap());
        assert!(store.put(envelope(2)).unwrap());
        assert_eq!(store.len(), 2);
        assert_eq!(store.get(&MessageId([1; 32])).unwrap(), Some(envelope(1)));
        assert_eq!(
            store.ids().unwrap(),
            vec![MessageId([1; 32]), MessageId([2; 32])]
        );
    }
}
