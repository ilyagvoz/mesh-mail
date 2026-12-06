//! The client library every Mesh Mail app builds on. It keeps a local
//! mailbox so the app works offline, and syncs with its home node when it
//! can reach it. Placeholder skeleton.

use mm_core::{Address, Envelope, MemoryStore, MessageStore, StoreError};

/// A user's local view of their mailbox.
#[derive(Debug)]
pub struct Client {
    address: Address,
    outbox: MemoryStore,
    inbox: MemoryStore,
}

impl Client {
    pub fn new(address: Address) -> Self {
        Self {
            address,
            outbox: MemoryStore::new(),
            inbox: MemoryStore::new(),
        }
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Queues a message to send. It stays in the outbox, offline if need be,
    /// until the home node acknowledges it.
    pub fn queue_outgoing(&mut self, envelope: Envelope) -> Result<bool, StoreError> {
        self.outbox.put(envelope)
    }

    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    pub fn inbox_len(&self) -> usize {
        self.inbox.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mm_core::MessageId;

    #[test]
    fn queued_mail_waits_in_outbox() {
        let me = Address::parse("alice@node-a").unwrap();
        let mut client = Client::new(me.clone());
        let envelope = Envelope {
            id: MessageId([7; 32]),
            from: me,
            to: vec![Address::parse("bob@node-b").unwrap()],
            created_at_ms: 0,
            body: Vec::new(),
        };
        assert!(client.queue_outgoing(envelope.clone()).unwrap());
        assert!(!client.queue_outgoing(envelope).unwrap());
        assert_eq!(client.outbox_len(), 1);
        assert_eq!(client.inbox_len(), 0);
    }
}
