//! The device-to-node operations of design §8.5 on the wire, and the
//! directory material a node hands out for an address.
//!
//! Requests and responses are `mm-net` frames (`{0: op, 1: body}` and
//! `{0: status, 1: body}`). Signed objects inside them are carried as their
//! exact `mm-core` bytes, so nothing re-encodes a signature.

use mm_core::MessageId;
use mm_core::ids::MailboxId;
use mm_net::cbor::Value;

/// Device operation codes (design §8.5).
pub mod op {
    /// Mesh-state delta between nodes (directory records, §9).
    pub const STATE_DELTA: u64 = 2;
    /// Device reads of chunked objects, served by the node (`mm-node`).
    pub const CHUNK_HAVE: u64 = 8;
    pub const CHUNK_GET: u64 = 9;
    pub const MANIFEST_GET: u64 = 14;
    /// The trust feed: the allied nodes' keys (§12.9).
    pub const GET_OBJECTS: u64 = 4;
    pub const PULL: u64 = 20;
    pub const ACK: u64 = 21;
    pub const CHUNK_PUT: u64 = 22;
    pub const SUBMIT: u64 = 23;
    pub const RELEASE: u64 = 24;
    /// Certified read: a status-2 ReadReceipt in, the K3 grant out (§11.5).
    pub const OPEN_RELEASE: u64 = 25;
    pub const SEND_RECEIPT: u64 = 26;
    /// The user's own DeviceCerts and KeyBundles (§8.5, §11.4).
    pub const PUBLISH_KEYS: u64 = 28;
    pub const LOOKUP: u64 = 33;
}

/// Status codes this service adds to `mm_net::rpc::status` (design §8.5).
pub mod status {
    pub use mm_net::rpc::status::*;
    /// A recipient's keys changed since sealing; the body carries the
    /// current records.
    pub const STALE_KEY: u64 = 9;
    /// The sync cursor is no longer valid.
    pub const CURSOR_EXPIRED: u64 = 10;
    pub const UNSUPPORTED_SUITE: u64 = 16;
    /// Op 28: a certificate stored, but whose `not_before` is later than
    /// the node's HLC (design §11.4, v1.4 row 31).
    pub const NOT_YET_VALID: u64 = 23;
}

/// Why a frame did not parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub &'static str);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed frame: {}", self.0)
    }
}

impl std::error::Error for WireError {}

pub(crate) fn bytes_at(v: &Value, key: u64, what: &'static str) -> Result<Vec<u8>, WireError> {
    v.get(key)
        .and_then(Value::as_bytes)
        .map(<[u8]>::to_vec)
        .ok_or(WireError(what))
}

pub(crate) fn opt_bytes_at(v: &Value, key: u64) -> Option<Vec<u8>> {
    v.get(key).and_then(Value::as_bytes).map(<[u8]>::to_vec)
}

pub(crate) fn fixed_at<const N: usize>(
    v: &Value,
    key: u64,
    what: &'static str,
) -> Result<[u8; N], WireError> {
    v.get(key)
        .and_then(Value::as_bytes)
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or(WireError(what))
}

pub(crate) fn u64_at(v: &Value, key: u64, what: &'static str) -> Result<u64, WireError> {
    v.get(key).and_then(Value::as_u64).ok_or(WireError(what))
}

pub(crate) fn array_at<'a>(
    v: &'a Value,
    key: u64,
    what: &'static str,
) -> Result<&'a [Value], WireError> {
    v.get(key).and_then(Value::as_array).ok_or(WireError(what))
}

pub(crate) fn nullable(b: Option<Vec<u8>>) -> Value {
    b.map_or(Value::Null, Value::bytes)
}

/// Mailbox log entry kinds (design §12.1).
pub mod kind {
    pub const INCOMING: u8 = 1;
    pub const STATEMENT: u8 = 2;
    pub const READ_CAPSULE: u8 = 3;
    pub const SENT_COPY: u8 = 6;
}

/// One mailbox log entry: `{0: seq, 1: kind, 2: filed_hlc, 3: body}`,
/// and for a Sent copy `4: dests`.
///
/// Bodies by kind: 1 the `mm-core` IncomingMail bytes; 2
/// `{0: statement, 1: stamp/null}`; 3 `{0: msg_id, 1: capsule, 2: stamp}`;
/// 6 the `mm-core` SentCopy bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireEntry {
    pub seq: u64,
    pub kind: u8,
    pub filed_hlc: u64,
    pub body: Vec<u8>,
    /// Kind 6 only: the bytes of the chunked blob the Sent copy's key 9
    /// names (the Submission's key-4 list), when the node holds it whole
    /// and it is at most [`MAX_INLINE_DESTS`] bytes. Nobody signs it: a
    /// device checks it against the Submit before using it (§11.3).
    pub dests: Option<Vec<u8>>,
}

/// The largest key-9 list a Pull carries inline with its Sent copy.
pub const MAX_INLINE_DESTS: u64 = 64 * 1024;

impl WireEntry {
    pub fn to_value(&self) -> Value {
        let mut fields = vec![
            (0, Value::Uint(self.seq)),
            (1, Value::Uint(u64::from(self.kind))),
            (2, Value::Uint(self.filed_hlc)),
            (3, Value::bytes(self.body.clone())),
        ];
        if let Some(d) = &self.dests {
            fields.push((4, Value::bytes(d.clone())));
        }
        Value::map(fields)
    }

    pub fn from_value(v: &Value) -> Result<Self, WireError> {
        Ok(Self {
            seq: u64_at(v, 0, "entry seq")?,
            kind: u8::try_from(u64_at(v, 1, "entry kind")?).map_err(|_| WireError("kind"))?,
            filed_hlc: u64_at(v, 2, "entry hlc")?,
            body: bytes_at(v, 3, "entry body")?,
            dests: opt_bytes_at(v, 4),
        })
    }
}

/// The entries of a Pull page, cut to `max_bytes`: each entry counts its
/// body and its inline key-9 list, and the page ends before the first that
/// would pass the bound, keeping at least one. Also whether it cut any.
pub fn within_page(mut entries: Vec<WireEntry>, max_bytes: u32) -> (Vec<WireEntry>, bool) {
    let mut bytes = 0u64;
    let keep = entries
        .iter()
        .position(|e| {
            bytes += (e.body.len() + e.dests.as_ref().map_or(0, Vec::len)) as u64;
            bytes > u64::from(max_bytes)
        })
        .map_or(entries.len(), |i| i.max(1));
    let cut = keep < entries.len();
    entries.truncate(keep);
    (entries, cut)
}

/// A kind-2 body.
pub fn statement_body(statement: &[u8], stamp: Option<&[u8]>) -> Vec<u8> {
    Value::map([
        (0, Value::bytes(statement.to_vec())),
        (1, nullable(stamp.map(<[u8]>::to_vec))),
    ])
    .encode()
}

/// A Sent copy (kind 6) in brief, as the node sends it to the device that
/// submitted the message (design §12.1): `{0: msg_id}`.
pub fn brief_sent_copy(msg_id: &MessageId) -> Vec<u8> {
    Value::map([(0, Value::bytes(msg_id.0))]).encode()
}

/// The msg_id of a Sent copy in brief, or `None` for a whole one.
pub fn read_brief_sent_copy(body: &[u8]) -> Option<MessageId> {
    let v = Value::decode(body).ok()?;
    match &v {
        Value::Map(m) if m.len() == 1 => Some(MessageId(fixed_at(&v, 0, "msg_id").ok()?)),
        _ => None,
    }
}

/// Most msg_ids one Pull may name as the device's own submissions whose
/// statements it holds (key 6).
pub const MAX_PULL_OWN: usize = 16;

/// The device's own Submit statement in brief (kind 2, design §12.1).
pub const OWN_SUBMIT: u64 = 1;
/// The node's SubmissionReceipt for the device's own submission, in brief.
pub const OWN_SUBMISSION_RECEIPT: u64 = 2;

/// A statement of the device's own submission in brief, as the node sends
/// it to the device that submitted it and named it in Pull key 6:
/// `{9: index into key 6, 10: OWN_SUBMIT or OWN_SUBMISSION_RECEIPT}`.
pub fn brief_own_statement(index: usize, which: u64) -> Vec<u8> {
    Value::map([(9, Value::Uint(index as u64)), (10, Value::Uint(which))]).encode()
}

/// The index and kind of a kind-2 body in brief, or `None` for a whole one.
pub fn read_brief_own_statement(body: &[u8]) -> Option<(usize, u64)> {
    let v = Value::decode(body).ok()?;
    if v.get(0).is_some() {
        return None;
    }
    let i = usize::try_from(v.get(9)?.as_u64()?).ok()?;
    Some((i, v.get(10)?.as_u64()?))
}

/// Reads a kind-2 body.
pub fn read_statement_body(body: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), WireError> {
    let v = Value::decode(body).map_err(|_| WireError("statement entry"))?;
    Ok((bytes_at(&v, 0, "statement")?, opt_bytes_at(&v, 1)))
}

/// A kind-3 body.
pub fn capsule_body(msg_id: &MessageId, capsule: &[u8], stamp: &[u8]) -> Vec<u8> {
    Value::map([
        (0, Value::bytes(msg_id.0)),
        (1, Value::bytes(capsule.to_vec())),
        (2, Value::bytes(stamp.to_vec())),
    ])
    .encode()
}

/// Reads a kind-3 body.
pub fn read_capsule_body(body: &[u8]) -> Result<(MessageId, Vec<u8>, Vec<u8>), WireError> {
    let v = Value::decode(body).map_err(|_| WireError("capsule entry"))?;
    Ok((
        MessageId(fixed_at(&v, 0, "capsule msg_id")?),
        bytes_at(&v, 1, "capsule")?,
        bytes_at(&v, 2, "capsule stamp")?,
    ))
}

/// Most record digests one Lookup may name as held (key 1): 1024 of
/// them, about 10 KB, fit a severe link's 16 KiB frame.
pub const MAX_LOOKUP_HAVE: usize = 1024;

/// The digest of a trust feed's node list, as a device names the feed it
/// holds (GetObjects key 2).
pub fn feed_digest(nodes: &Value) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"MM1-FEED\0")
        .chain_update(nodes.encode())
        .finalize()[..8]
        .try_into()
        .expect("8 bytes")
}

/// A directory record's digest in Lookup key 1 (design §12.9): the first
/// 8 bytes of SHA-256 over the record's bytes as the node sent them. A
/// device names the records it holds, and the node leaves those out.
pub fn record_digest(material: &[u8]) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"MM1-DIRREC\0")
        .chain_update(material)
        .finalize()[..8]
        .try_into()
        .expect("8 bytes")
}

/// A directory record as one node passes it to another (STATE_DELTA, op
/// 2): `{0: version, 1: material, 2: seal}`. A node keeps, per address,
/// the record at the highest version, so the version is the home node's
/// word too: `seal` is the home node's signature over [`seal_input`], and
/// a record without one, or whose seal another key made, is refused.
/// Neither an allied relay nor a thief of a relay's key can raise an old
/// record's version, or give it new contents at its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirRecord {
    pub version: u64,
    /// The [`Material`] exactly as its home node encoded it.
    pub material: Vec<u8>,
    pub seal: [u8; 64],
}

impl DirRecord {
    pub fn to_value(&self) -> Value {
        Value::map([
            (0, Value::Uint(self.version)),
            (1, Value::bytes(self.material.clone())),
            (2, Value::bytes(self.seal)),
        ])
    }

    /// Reads one record. A record whose key 2 is missing or not 64 bytes
    /// (one from a node that does not seal versions yet) is `None`: it is
    /// refused, the others of its request are not.
    pub fn from_value(v: &Value) -> Result<Option<Self>, WireError> {
        let version = u64_at(v, 0, "version")?;
        let material = bytes_at(v, 1, "material")?;
        Ok(fixed_at::<64>(v, 2, "seal").ok().map(|seal| Self {
            version,
            material,
            seal,
        }))
    }
}

/// What a home node signs for a record's version (design §12.9, v1.4 row
/// 49): `"MM1-DIRVER" ‖ 0x00 ‖ mesh_id ‖ u64be(version) ‖
/// SHA-256(material)`, over the material's exact bytes. The address is in
/// the material, and the key that checks the seal is that of the node the
/// address names, so a seal holds for one address, one version and one
/// content in one mesh.
pub fn seal_input(mesh: &mm_core::ids::MeshId, version: u64, material: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut m = Vec::with_capacity(11 + 32 + 8 + 32);
    m.extend_from_slice(b"MM1-DIRVER\0");
    m.extend_from_slice(&mesh.0);
    m.extend_from_slice(&version.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(material));
    m
}

/// What a node knows of one address (Lookup, op 33): the user's
/// certificate (signed by the home node), every DeviceCert and the current
/// KeyBundle (signed by the user's identity key), and the home node's
/// NodeKeys (its release key; signed by the node).
///
/// `{0: address, 1: mailbox, 2: user_cert, 3: [device_cert], 4: key_bundle,
///   5: node_keys}`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Material {
    pub address: String,
    pub mailbox: MailboxId,
    pub user_cert: Vec<u8>,
    pub device_certs: Vec<Vec<u8>>,
    pub key_bundle: Vec<u8>,
    pub node_keys: Vec<u8>,
}

impl Material {
    pub fn to_value(&self) -> Value {
        Value::map([
            (0, Value::text(self.address.clone())),
            (1, Value::bytes(self.mailbox.0)),
            (2, Value::bytes(self.user_cert.clone())),
            (
                3,
                Value::Array(
                    self.device_certs
                        .iter()
                        .map(|c| Value::bytes(c.clone()))
                        .collect(),
                ),
            ),
            (4, Value::bytes(self.key_bundle.clone())),
            (5, Value::bytes(self.node_keys.clone())),
        ])
    }

    pub fn encode(&self) -> Vec<u8> {
        self.to_value().encode()
    }

    pub fn from_value(v: &Value) -> Result<Self, WireError> {
        Ok(Self {
            address: v
                .get(0)
                .and_then(Value::as_text)
                .ok_or(WireError("material address"))?
                .to_owned(),
            mailbox: MailboxId(fixed_at(v, 1, "material mailbox")?),
            user_cert: bytes_at(v, 2, "material user cert")?,
            device_certs: array_at(v, 3, "material device certs")?
                .iter()
                .map(|c| {
                    c.as_bytes()
                        .map(<[u8]>::to_vec)
                        .ok_or(WireError("device cert"))
                })
                .collect::<Result<_, _>>()?,
            key_bundle: bytes_at(v, 4, "material key bundle")?,
            node_keys: bytes_at(v, 5, "material node keys")?,
        })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        Self::from_value(&Value::decode(bytes).map_err(|_| WireError("material"))?)
    }
}

/// One allied node as the trust feed gives it: `{0: node id, 1: signing
/// key, 2: name}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    pub id: [u8; 32],
    pub key: [u8; 32],
    pub name: String,
}

impl NodeEntry {
    pub fn to_value(&self) -> Value {
        Value::map([
            (0, Value::bytes(self.id)),
            (1, Value::bytes(self.key)),
            (2, Value::text(self.name.clone())),
        ])
    }

    pub fn from_value(v: &Value) -> Result<Self, WireError> {
        Ok(Self {
            id: fixed_at(v, 0, "node id")?,
            key: fixed_at(v, 1, "node key")?,
            name: v
                .get(2)
                .and_then(Value::as_text)
                .ok_or(WireError("node name"))?
                .to_owned(),
        })
    }
}

#[cfg(test)]
mod page_tests {
    use super::*;

    fn entry(seq: u64, body: usize, dests: Option<usize>) -> WireEntry {
        WireEntry {
            seq,
            kind: kind::SENT_COPY,
            filed_hlc: 0,
            body: vec![0; body],
            dests: dests.map(|n| vec![0; n]),
        }
    }

    #[test]
    fn an_inline_list_counts_against_the_page() {
        let es = vec![
            entry(1, 10, Some(50)),
            entry(2, 10, Some(50)),
            entry(3, 10, None),
        ];
        let (page, cut) = within_page(es.clone(), 100);
        assert_eq!(page.iter().map(|e| e.seq).collect::<Vec<_>>(), [1]);
        assert!(cut);
        let (page, cut) = within_page(es.clone(), 130);
        assert_eq!(page.len(), 3);
        assert!(!cut);
        // One entry larger than the bound still goes, alone.
        let (page, cut) = within_page(es, 5);
        assert_eq!(page.len(), 1);
        assert!(cut);
        assert_eq!(within_page(vec![], 5), (vec![], false));
    }
}
