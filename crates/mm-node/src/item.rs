//! Routable items as the store-and-forward layer sees them.
//!
//! Envelopes and receipt envelopes (design §10.1) travel as opaque bytes,
//! addressed by a content id. The node needs only a few facts about each:
//! where it goes, until when, how urgent it is, which chunked objects it
//! references, and whether it is an acceptance that ends another item's
//! journey. An [`ItemCodec`] supplies those facts and checks the item.
//!
//! The message formats and signatures are being built in the core and
//! crypto crates. When they land, an `ItemCodec` over the real Envelope
//! (id = its `oid`, `parse` = full verification, `accept_receipt` = a
//! signed AcceptReceipt in a ReceiptEnvelope) replaces [`TestCodec`]; the
//! store and the transport do not change.

use std::fmt;

use mm_net::cbor::Value;
use mm_net::{NodeId, PeerId};
use sha2::{Digest, Sha256};

use crate::chunks::ChunkRef;

/// Content id of a routable item. Every copy of the same bytes has the same
/// id, so a resend never makes a duplicate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ItemId(pub [u8; 32]);

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ItemId({self})")
    }
}

/// A mailbox id: 16 bytes chosen by the home node (design §3.4).
pub type MailboxId = [u8; 16];

/// Mail travels to a mailbox; receipts travel back to an origin node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    /// An Envelope: the origin keeps a copy until it is accepted.
    Mail = 1,
    /// A ReceiptEnvelope: forwarded hop by hop, never itself acknowledged.
    Receipt = 2,
}

impl ItemKind {
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(Self::Mail),
            2 => Some(Self::Receipt),
            _ => None,
        }
    }
}

/// What the node needs to know about an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemMeta {
    pub kind: ItemKind,
    /// The node that took the item from its sender.
    pub origin: NodeId,
    /// The destination node.
    pub dest: NodeId,
    /// Absolute expiry, ms since the Unix epoch.
    pub ttl_ms: u64,
    /// 0 highest to 3.
    pub prio: u8,
    /// Mailboxes it is filed into at the destination.
    pub mailboxes: Vec<MailboxId>,
    /// Chunked objects (long bodies, attachments) it references; a node
    /// takes custody only once it holds all of them.
    pub chunks: Vec<ChunkRef>,
    /// Items this one reports as accepted at their destination.
    pub accepts: Vec<ItemId>,
}

/// Why an item was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemError {
    TooLarge,
    Malformed(String),
    BadSignature,
}

impl fmt::Display for ItemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("item too large"),
            Self::Malformed(why) => write!(f, "malformed item: {why}"),
            Self::BadSignature => f.write_str("item signature does not verify"),
        }
    }
}

impl std::error::Error for ItemError {}

/// A Bounce to file for a local sender: the sender's mailbox, the Bounce's
/// id and its bytes.
pub type Bounce = (MailboxId, ItemId, Vec<u8>);

/// [`ItemCodec::filed`] could not file an item's content yet, for a reason
/// that may pass (a full disk, a store error, mesh time not settled). The
/// node keeps what is owed for the item, its acceptance or its receipts,
/// and housekeeping hands the item over again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotFiled;

impl fmt::Display for NotFiled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("item content not filed yet")
    }
}

impl std::error::Error for NotFiled {}

/// Reads, checks and names routable items.
pub trait ItemCodec: Send + Sync + fmt::Debug + 'static {
    /// The content id (for the real Envelope: its `oid`).
    fn id(&self, bytes: &[u8]) -> ItemId;

    /// Checks an item and extracts what routing needs. An item that fails
    /// is dropped and never stored or forwarded.
    fn parse(&self, bytes: &[u8]) -> Result<ItemMeta, ItemError>;

    /// The acceptance to send back to the item's origin once this node,
    /// its destination, has filed it. Must be the same bytes every time
    /// for the same item and node, so a re-issued acceptance is a
    /// duplicate, not a new item. `None` for items that are not
    /// acknowledged (receipts).
    fn accept_receipt(&self, id: ItemId, meta: &ItemMeta, filed_by: NodeId) -> Option<Vec<u8>>;

    /// Called each time this node, the item's destination, has filed it
    /// (again on a duplicate or a re-offer, with `newly` false), after the
    /// store committed. Returns an item to route back, if any: by default
    /// [`accept_receipt`](Self::accept_receipt) for mail from another
    /// node. A real codec files the item's content here (design §11.4,
    /// §20.1); it must be idempotent and return the same bytes each time.
    /// `Ok(None)`: nothing is owed for the item. [`NotFiled`]: its content
    /// is not filed yet, and the node offers it again later.
    fn filed(
        &self,
        id: ItemId,
        bytes: &[u8],
        meta: &ItemMeta,
        filed_by: NodeId,
        newly: bool,
    ) -> Result<Option<Vec<u8>>, NotFiled> {
        let _ = (bytes, newly);
        if meta.kind == ItemKind::Mail && meta.origin != filed_by {
            Ok(self.accept_receipt(id, meta, filed_by))
        } else {
            Ok(None)
        }
    }

    /// The Bounce (reason 1, TTL expired) that this node, the origin of
    /// mail `id`, files for its own sender when its copy expires with no
    /// acceptance (design §10.5): the sender's mailbox, the Bounce's id and
    /// its bytes. It is filed here, never routed. `None` when there is no
    /// local sender to tell. The real codec finds the sender from its own
    /// Submit records and signs the Bounce.
    fn ttl_bounce(&self, id: ItemId, bytes: &[u8], meta: &ItemMeta) -> Option<Bounce> {
        let _ = (id, bytes, meta);
        None
    }
}

/// TEST ONLY: items as plain CBOR maps, id = SHA-256 of the bytes.
///
/// `{0: kind, 1: origin, 2: dest, 3: ttl_ms, 4: prio, 5: [mailbox],
///   6: [{0: root, 1: count, 2: chunk_size}], 7: payload, 8: [accepted id],
///   9: sender mailbox (optional)}`
///
/// It checks shape and size but nothing cryptographic: it stands in for
/// the signed Envelope until the core and crypto crates provide it.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestCodec;

/// An item for [`TestCodec`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestItem {
    pub meta: ItemMeta,
    pub payload: Vec<u8>,
    /// The local sender's mailbox at the origin, for its TTL bounce.
    pub sender: Option<MailboxId>,
}

impl TestItem {
    pub fn mail(
        origin: NodeId,
        dest: NodeId,
        mailbox: MailboxId,
        ttl_ms: u64,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            meta: ItemMeta {
                kind: ItemKind::Mail,
                origin,
                dest,
                ttl_ms,
                prio: 0,
                mailboxes: vec![mailbox],
                chunks: Vec::new(),
                accepts: Vec::new(),
            },
            payload: payload.into(),
            sender: None,
        }
    }

    pub fn with_sender(mut self, mailbox: MailboxId) -> Self {
        self.sender = Some(mailbox);
        self
    }

    pub fn with_chunks(mut self, chunks: Vec<ChunkRef>) -> Self {
        self.meta.chunks = chunks;
        self
    }

    pub fn with_prio(mut self, prio: u8) -> Self {
        self.meta.prio = prio;
        self
    }

    pub fn encode(&self) -> Vec<u8> {
        let m = &self.meta;
        let ids = |v: &[[u8; 32]]| Value::Array(v.iter().map(|x| Value::bytes(*x)).collect());
        let mut entries = vec![
            (0, Value::Uint(m.kind as u64)),
            (1, Value::bytes(m.origin.0)),
            (2, Value::bytes(m.dest.0)),
            (3, Value::Uint(m.ttl_ms)),
            (4, Value::Uint(u64::from(m.prio))),
            (
                5,
                Value::Array(m.mailboxes.iter().map(|x| Value::bytes(*x)).collect()),
            ),
            (
                6,
                Value::Array(
                    m.chunks
                        .iter()
                        .map(|c| {
                            Value::map([
                                (0, Value::bytes(c.root)),
                                (1, Value::Uint(c.count)),
                                (2, Value::Uint(c.chunk_size)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (7, Value::bytes(self.payload.clone())),
            (8, ids(&m.accepts.iter().map(|a| a.0).collect::<Vec<_>>())),
        ];
        if let Some(mb) = self.sender {
            entries.push((9, Value::bytes(mb)));
        }
        Value::map(entries).encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ItemError> {
        let bad = |e: mm_net::cbor::CborError| ItemError::Malformed(e.to_string());
        let v = Value::decode(bytes).map_err(bad)?;
        let kind = ItemKind::from_u64(v.req_u64(0).map_err(bad)?)
            .ok_or_else(|| ItemError::Malformed("unknown kind".into()))?;
        let fixed = |a: &[Value]| -> Result<Vec<[u8; 32]>, ItemError> {
            a.iter()
                .map(|x| {
                    x.as_bytes()
                        .and_then(|b| <[u8; 32]>::try_from(b).ok())
                        .ok_or_else(|| ItemError::Malformed("bad id".into()))
                })
                .collect()
        };
        let mailboxes = v
            .opt_array(5)
            .map_err(bad)?
            .iter()
            .map(|x| {
                x.as_bytes()
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .ok_or_else(|| ItemError::Malformed("bad mailbox".into()))
            })
            .collect::<Result<_, _>>()?;
        let prio = v.req_u64(4).map_err(bad)?;
        if prio > 3 {
            return Err(ItemError::Malformed("prio above 3".into()));
        }
        Ok(Self {
            meta: ItemMeta {
                kind,
                origin: PeerId(v.req_array_n(1).map_err(bad)?),
                dest: PeerId(v.req_array_n(2).map_err(bad)?),
                ttl_ms: v.req_u64(3).map_err(bad)?,
                prio: prio as u8,
                mailboxes,
                chunks: v
                    .opt_array(6)
                    .map_err(bad)?
                    .iter()
                    .map(|c| {
                        Ok(ChunkRef {
                            root: c.req_array_n(0).map_err(bad)?,
                            count: c.req_u64(1).map_err(bad)?,
                            chunk_size: c.req_u64(2).map_err(bad)?,
                        })
                    })
                    .collect::<Result<_, ItemError>>()?,
                accepts: fixed(v.opt_array(8).map_err(bad)?)?
                    .into_iter()
                    .map(ItemId)
                    .collect(),
            },
            payload: v.req_bytes(7).map_err(bad)?.to_vec(),
            sender: v
                .get(9)
                .and_then(Value::as_bytes)
                .and_then(|b| <[u8; 16]>::try_from(b).ok()),
        })
    }
}

impl ItemCodec for TestCodec {
    fn id(&self, bytes: &[u8]) -> ItemId {
        ItemId(Sha256::digest(bytes).into())
    }

    fn parse(&self, bytes: &[u8]) -> Result<ItemMeta, ItemError> {
        TestItem::decode(bytes).map(|i| i.meta)
    }

    fn accept_receipt(&self, id: ItemId, meta: &ItemMeta, filed_by: NodeId) -> Option<Vec<u8>> {
        if meta.kind != ItemKind::Mail {
            return None;
        }
        let receipt = TestItem {
            meta: ItemMeta {
                kind: ItemKind::Receipt,
                origin: filed_by,
                dest: meta.origin,
                ttl_ms: meta.ttl_ms,
                prio: 0,
                mailboxes: Vec::new(),
                chunks: Vec::new(),
                accepts: vec![id],
            },
            payload: Vec::new(),
            sender: None,
        };
        Some(receipt.encode())
    }

    fn ttl_bounce(&self, id: ItemId, bytes: &[u8], meta: &ItemMeta) -> Option<Bounce> {
        let sender = TestItem::decode(bytes).ok()?.sender?;
        if meta.kind != ItemKind::Mail {
            return None;
        }
        let mut payload = b"bounce reason 1 ".to_vec();
        payload.extend_from_slice(&id.0);
        let bounce = TestItem {
            meta: ItemMeta {
                kind: ItemKind::Receipt,
                origin: meta.origin,
                dest: meta.origin,
                ttl_ms: meta.ttl_ms,
                prio: 0,
                mailboxes: vec![sender],
                chunks: Vec::new(),
                accepts: Vec::new(),
            },
            payload,
            sender: None,
        }
        .encode();
        Some((sender, self.id(&bounce), bounce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_items_round_trip_and_receipts_are_deterministic() {
        let a = PeerId::for_test_name("a");
        let b = PeerId::for_test_name("b");
        let item = TestItem::mail(a, b, [7; 16], 1_000, b"hello".to_vec())
            .with_chunks(vec![ChunkRef {
                root: [3; 32],
                count: 2,
                chunk_size: 4096,
            }])
            .with_prio(2);
        let bytes = item.encode();
        assert_eq!(TestItem::decode(&bytes).unwrap(), item);
        let codec = TestCodec;
        let id = codec.id(&bytes);
        let r1 = codec.accept_receipt(id, &item.meta, b).unwrap();
        let r2 = codec.accept_receipt(id, &item.meta, b).unwrap();
        assert_eq!(r1, r2);
        let rm = codec.parse(&r1).unwrap();
        assert_eq!(rm.kind, ItemKind::Receipt);
        assert_eq!(rm.dest, a);
        assert_eq!(rm.accepts, vec![id]);
        assert!(codec.accept_receipt(codec.id(&r1), &rm, a).is_none());
    }

    #[test]
    fn malformed_items_are_refused() {
        assert!(TestCodec.parse(b"\x00").is_err());
        assert!(TestCodec.parse(&[0xa0]).is_err());
    }
}
