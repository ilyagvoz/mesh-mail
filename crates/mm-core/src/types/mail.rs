//! Mail objects (design §11.2–§11.6, §12.1): the inner Message, the Submit
//! statement, Envelopes, recipient entries, the Submission payload and the
//! mailbox entries a device opens.

use std::fmt;

use crate::cbor::{Map, MapBuilder, Value};
use crate::ids::{Kid, MailboxId, MessageId, NodeId, Oid};
use crate::object::{
    Body, Fields, FormatError, ObjectType, SignedObject, as_array, as_bytes, as_fixed,
    fixed_list_value,
};
use crate::params::Limits;
use crate::types::identity::{UserRef, user_refs_from, user_refs_value};

/// The required body part's media type.
pub const MIME_TEXT_PLAIN: &str = "text/plain; charset=utf-8";
/// The optional body part's media type.
pub const MIME_TEXT_MARKDOWN: &str = "text/markdown";
/// The media type of a long body sent as an attachment (§11.6).
pub const MIME_LONG_BODY: &str = "message/x-mm1-body";

/// Longest subject, in bytes.
pub const MAX_SUBJECT_BYTES: usize = 998;
/// Most thread ancestors in `refs`.
pub const MAX_REFS: usize = 32;

/// One body part: `{0: mime, 1: content}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub mime: String,
    pub content: Vec<u8>,
}

/// What receipts the sender asks for: `{0: read, 1: certified_read}`.
/// Delivery receipts are always produced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiptRequest {
    pub read: bool,
    pub certified_read: bool,
}

/// An attachment's reference inside the Message (§11.6). It carries the
/// attachment's key, so it is secret: the key is wiped on drop and never
/// printed.
#[derive(Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    pub name: String,
    pub mime: String,
    /// Plaintext bytes.
    pub size: u64,
    pub key: [u8; 32],
    pub nonce_prefix: [u8; 7],
    pub chunk_size: u64,
    pub count: u64,
    /// Merkle root of the chunk ids.
    pub root: [u8; 32],
    pub compressed: bool,
}

impl Drop for AttachmentRef {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("size", &self.size)
            .field("key", &"[redacted]")
            .field("chunk_size", &self.chunk_size)
            .field("count", &self.count)
            .field("compressed", &self.compressed)
            .finish()
    }
}

impl AttachmentRef {
    /// The reference on its own, as CBOR: how a device keeps it between
    /// opening a message and fetching the attachment's chunks.
    pub fn encode(&self) -> Vec<u8> {
        crate::cbor::encode(&self.to_value())
    }

    /// Reads a reference written by [`encode`](Self::encode), with the
    /// checks the Message applies to it.
    pub fn decode(bytes: &[u8], limits: &Limits) -> Result<Self, FormatError> {
        let v = crate::cbor::decode(bytes, limits.max_object_bytes)?;
        let m = Fields::nested(&v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8], limits)?;
        Self::from_value(&v, 26, &m)
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.name.as_str())
            .put(1, self.mime.as_str())
            .put(2, self.size)
            .put(3, self.key)
            .put(4, self.nonce_prefix)
            .put(5, self.chunk_size)
            .put(6, self.count)
            .put(7, self.root)
            .put(8, self.compressed);
        Value::Map(b.build())
    }

    fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3, 4, 5, 6, 7, 8], f.limits())?;
        let a = Self {
            name: m.text(0)?.to_owned(),
            mime: m.text(1)?.to_owned(),
            size: m.uint(2)?,
            key: m.fixed(3)?,
            nonce_prefix: m.fixed(4)?,
            chunk_size: m.uint(5)?,
            count: m.uint(6)?,
            root: m.fixed(7)?,
            compressed: m.bool(8)?,
        };
        if a.chunk_size == 0 || a.count == 0 || a.count > u64::from(u32::MAX) {
            return Err(FormatError::Invalid {
                key,
                why: "attachment chunking is out of range",
            });
        }
        Ok(a)
    }
}

/// Message (t = 48): the plaintext statement signed by the sender's device.
/// It exists only inside encryption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Random; the same in all Bcc variants of one message.
    pub uid: [u8; 16],
    pub from: UserRef,
    pub to: Vec<UserRef>,
    pub cc: Vec<UserRef>,
    /// Only in a Bcc variant, or in the sender's own Sent copy.
    pub bcc: Option<Vec<UserRef>>,
    pub subject: String,
    /// Sender's wall clock at sending, in milliseconds.
    pub date: u64,
    pub in_reply_to: Option<Oid>,
    pub refs: Vec<Oid>,
    pub parts: Vec<Part>,
    pub attachments: Vec<AttachmentRef>,
    pub receipts: ReceiptRequest,
    /// The sender's DeviceCert, so the message verifies on its own.
    pub device_cert: SignedObject,
    /// The sender's UserCert.
    pub user_cert: SignedObject,
    pub resend_of: Option<Oid>,
    pub expires: Option<u64>,
}

impl Message {
    /// Every recipient visible in this variant: `to`, `cc` and `bcc`.
    pub fn all_recipients(&self) -> impl Iterator<Item = &UserRef> {
        self.to
            .iter()
            .chain(self.cc.iter())
            .chain(self.bcc.iter().flatten())
    }
}

impl Body for Message {
    const TYPE: ObjectType = ObjectType::Message;

    fn write_fields(&self, b: &mut MapBuilder) {
        let parts = self
            .parts
            .iter()
            .map(|p| {
                let mut pb = MapBuilder::new();
                pb.put(0, p.mime.as_str()).put(1, p.content.clone());
                Value::Map(pb.build())
            })
            .collect::<Vec<_>>();
        let mut rb = MapBuilder::new();
        rb.put(0, self.receipts.read)
            .put(1, self.receipts.certified_read);
        b.put(16, self.uid)
            .put(17, self.from.to_value())
            .put(18, user_refs_value(&self.to))
            .put(19, user_refs_value(&self.cc))
            .put_opt(20, self.bcc.as_deref().map(user_refs_value))
            .put(21, self.subject.as_str())
            .put(22, self.date)
            .put_nullable(23, self.in_reply_to.map(|o| o.0))
            .put(
                24,
                Value::Array(self.refs.iter().map(|o| Value::from(o.0)).collect()),
            )
            .put(25, Value::Array(parts))
            .put(
                26,
                Value::Array(
                    self.attachments
                        .iter()
                        .map(AttachmentRef::to_value)
                        .collect(),
                ),
            )
            .put(27, rb.build())
            .put(28, self.device_cert.to_bytes())
            .put(29, self.user_cert.to_bytes())
            .put_nullable(30, self.resend_of.map(|o| o.0))
            .put_nullable(31, self.expires);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let subject = f.text(21)?;
        if subject.len() > MAX_SUBJECT_BYTES {
            return Err(FormatError::Invalid {
                key: 21,
                why: "subject longer than 998 bytes",
            });
        }
        let refs: Vec<Oid> = f
            .fixed_list::<32>(24, MAX_REFS)?
            .into_iter()
            .map(Oid)
            .collect();
        let mut parts = Vec::new();
        for v in f.array(25)? {
            let p = Fields::nested(v, Some(25), &[0, 1], f.limits())?;
            let part = Part {
                mime: p.text(0)?.to_owned(),
                content: p.bytes(1)?.to_vec(),
            };
            if part.mime != MIME_TEXT_PLAIN && part.mime != MIME_TEXT_MARKDOWN {
                return Err(FormatError::Invalid {
                    key: 25,
                    why: "body parts are text/plain or text/markdown only",
                });
            }
            if std::str::from_utf8(&part.content).is_err() {
                return Err(FormatError::Invalid {
                    key: 25,
                    why: "a text part is not UTF-8",
                });
            }
            parts.push(part);
        }
        // One required text/plain part and at most one text/markdown part
        // (§11.2): two text parts under one signature could show different
        // texts to different clients.
        let plain = parts.iter().filter(|p| p.mime == MIME_TEXT_PLAIN).count();
        let markdown = parts
            .iter()
            .filter(|p| p.mime == MIME_TEXT_MARKDOWN)
            .count();
        if plain != 1 || markdown > 1 {
            return Err(FormatError::Invalid {
                key: 25,
                why: "exactly one text/plain part and at most one text/markdown part",
            });
        }
        let attachments = f
            .array(26)?
            .iter()
            .map(|v| AttachmentRef::from_value(v, 26, f))
            .collect::<Result<Vec<_>, _>>()?;
        // max_message_bytes counts the attachments too (§15).
        let total = attachments
            .iter()
            .try_fold(0u64, |sum, a| sum.checked_add(a.size));
        if total.is_none_or(|t| t > f.limits().max_message_bytes as u64) {
            return Err(FormatError::Invalid {
                key: 26,
                why: "attachments larger than max_message_bytes in total",
            });
        }
        let r = Fields::nested(f.value(27)?, Some(27), &[0, 1], f.limits())?;
        let bcc = f
            .opt_array(20)?
            .map(|items| user_refs_from(items, 20, f))
            .transpose()?;
        let device_cert = f.signed(28)?;
        let user_cert = f.signed(29)?;
        if device_cert.t() != ObjectType::DeviceCert || user_cert.t() != ObjectType::UserCert {
            return Err(FormatError::Invalid {
                key: 28,
                why: "embedded certificates have the wrong type",
            });
        }
        Ok(Self {
            uid: f.fixed(16)?,
            from: UserRef::from_value(f.value(17)?, 17, f)?,
            to: user_refs_from(f.array(18)?, 18, f)?,
            cc: user_refs_from(f.array(19)?, 19, f)?,
            bcc,
            subject: subject.to_owned(),
            date: f.uint(22)?,
            in_reply_to: f.null_fixed(23)?.map(Oid),
            refs,
            parts,
            attachments,
            receipts: ReceiptRequest {
                read: r.bool(0)?,
                certified_read: r.bool(1)?,
            },
            device_cert,
            user_cert,
            resend_of: f.null_fixed(30)?.map(Oid),
            expires: f.null_uint(31)?,
        })
    }
}

/// Message priority, 0 (highest) to 3.
fn check_prio(prio: u64, key: u64) -> Result<u8, FormatError> {
    u8::try_from(prio)
        .ok()
        .filter(|p| *p <= 3)
        .ok_or(FormatError::Invalid {
            key,
            why: "priority must be 0 to 3",
        })
}

/// Submit (t = 47), signed by the sender's device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submit {
    pub msg_id: MessageId,
    pub dests: Vec<NodeId>,
    pub rcpt_count: u64,
    /// SHA-256 of the sorted, concatenated recipient mailbox ids.
    pub rcpt_digest: [u8; 32],
    /// Sealed body plus attachment ciphertext, in bytes.
    pub size: u64,
    /// Attachment roots.
    pub attachments: Vec<[u8; 32]>,
    pub prio: u8,
    /// Absolute expiry, in milliseconds.
    pub ttl: u64,
    /// `SHA-256("MM1-LISTS" ‖ 0x00 ‖ lh_1 ‖ lh_2 ‖ …)` over the list hash of
    /// every sealed list, in the order of Submission key 4 (design v1.3
    /// §11.3 step 9).
    pub lists: [u8; 32],
}

impl Body for Submit {
    const TYPE: ObjectType = ObjectType::Submit;

    fn write_fields(&self, b: &mut MapBuilder) {
        let dests: Vec<[u8; 32]> = self.dests.iter().map(|d| d.0).collect();
        b.put(16, self.msg_id.0)
            .put(17, fixed_list_value(&dests))
            .put(18, self.rcpt_count)
            .put(19, self.rcpt_digest)
            .put(20, self.size)
            .put(21, fixed_list_value(&self.attachments))
            .put(22, self.prio)
            .put(23, self.ttl)
            .put(24, self.lists);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let refs = f.limits().max_submit_refs;
        let dests: Vec<NodeId> = f.fixed_list::<32>(17, refs)?.into_iter().map(Kid).collect();
        if dests.is_empty() {
            return Err(FormatError::Invalid {
                key: 17,
                why: "a submission names at least one destination",
            });
        }
        let attachments: Vec<[u8; 32]> = f.fixed_list(21, refs)?;
        if dests.len() + attachments.len() > refs {
            return Err(FormatError::Invalid {
                key: 21,
                why: "more sealed lists and attachments than max_submit_refs",
            });
        }
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            dests,
            rcpt_count: f.uint(18)?,
            rcpt_digest: f.fixed(19)?,
            size: f.uint(20)?,
            attachments,
            prio: check_prio(f.uint(22)?, 22)?,
            ttl: f.uint(23)?,
            lists: f.fixed(24)?,
        })
    }
}

/// `{0: root, 1: count, 2: chunk_size, 3: total}`: what nodes see of an
/// attachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentInfo {
    pub root: [u8; 32],
    pub count: u64,
    pub chunk_size: u64,
    /// Total ciphertext bytes.
    pub total: u64,
}

impl AttachmentInfo {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.root)
            .put(1, self.count)
            .put(2, self.chunk_size)
            .put(3, self.total);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3], f.limits())?;
        let info = Self {
            root: m.fixed(0)?,
            count: m.uint(1)?,
            chunk_size: m.uint(2)?,
            total: m.uint(3)?,
        };
        if !info.is_consistent() {
            return Err(FormatError::Invalid {
                key,
                why: "attachment chunk size, count and total do not fit together",
            });
        }
        Ok(info)
    }

    /// Whether the numbers can describe a STREAM-encrypted attachment
    /// (§11.6): a chunk size that is a power of two from 16 KiB to 1 MiB,
    /// 1 to 2^32 − 1 chunks, every chunk but the last full, and each
    /// chunk's ciphertext its plaintext plus the 16-byte tag.
    pub fn is_consistent(&self) -> bool {
        const TAG: u64 = 16;
        if !self.chunk_size.is_power_of_two()
            || !(16 * 1024..=1024 * 1024).contains(&self.chunk_size)
            || self.count == 0
            || self.count > u64::from(u32::MAX)
        {
            return false;
        }
        let full = self.chunk_size + TAG;
        let (Some(max), Some(before_last)) = (
            self.count.checked_mul(full),
            (self.count - 1).checked_mul(full),
        ) else {
            return false;
        };
        (before_last + TAG + 1..=max).contains(&self.total)
    }
}

fn attachment_infos_value(items: &[AttachmentInfo]) -> Value {
    Value::Array(items.iter().map(AttachmentInfo::to_value).collect())
}

fn attachment_infos_from(
    items: &[Value],
    key: u64,
    f: &Fields<'_>,
) -> Result<Vec<AttachmentInfo>, FormatError> {
    items
        .iter()
        .map(|v| AttachmentInfo::from_value(v, key, f))
        .collect()
}

/// An HPKE ciphertext as `[enc, ct]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
}

impl Sealed {
    /// `enc` and `ct` together, as size limits count them.
    pub fn len(&self) -> usize {
        self.enc.len() + self.ct.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn to_value(&self) -> Value {
        Value::Array(vec![
            Value::Bytes(self.enc.clone()),
            Value::Bytes(self.ct.clone()),
        ])
    }

    pub fn from_value(v: &Value, key: u64) -> Result<Self, FormatError> {
        match as_array(v, key)? {
            [enc, ct] => Ok(Self {
                enc: as_bytes(enc, key)?.to_vec(),
                ct: as_bytes(ct, key)?.to_vec(),
            }),
            _ => Err(FormatError::WrongKind {
                key: Some(key),
                expected: "[enc, ct]",
            }),
        }
    }
}

/// Envelope (t = 32), signed by the origin node: one per destination node
/// (or per sealed recipient list) per message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub msg_id: MessageId,
    pub dest: NodeId,
    /// Absolute expiry, in milliseconds.
    pub ttl: u64,
    pub prio: u8,
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    /// The sealed body, at most `inline_body_max` bytes, tag included.
    pub body: Vec<u8>,
    pub release_epoch: u64,
    pub suite: u64,
    pub rcpts_sealed: Sealed,
    pub attachments: Vec<AttachmentInfo>,
    /// The sealed list's wrap commitment, copied from the Submission
    /// (design v1.3 §11.3 step 6); the destination checks it before filing.
    pub wraps: [u8; 32],
}

impl Body for Envelope {
    const TYPE: ObjectType = ObjectType::Envelope;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.msg_id.0)
            .put(17, self.dest.0)
            .put(18, self.ttl)
            .put(19, self.prio)
            .put(20, self.body_salt)
            .put(21, self.key_commit)
            .put(22, self.body.clone())
            .put(23, self.release_epoch)
            .put(24, self.suite)
            .put(25, self.rcpts_sealed.to_value())
            .put(26, attachment_infos_value(&self.attachments))
            .put(27, self.wraps);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let body = f.bytes(22)?;
        if body.len() > f.limits().inline_body_max {
            return Err(FormatError::Invalid {
                key: 22,
                why: "sealed body longer than inline_body_max",
            });
        }
        let rcpts_sealed = Sealed::from_value(f.value(25)?, 25)?;
        if rcpts_sealed.len() > f.limits().max_rcpts_sealed {
            return Err(FormatError::Invalid {
                key: 25,
                why: "sealed recipient list longer than max_rcpts_sealed",
            });
        }
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            dest: Kid(f.fixed(17)?),
            ttl: f.uint(18)?,
            prio: check_prio(f.uint(19)?, 19)?,
            body_salt: f.fixed(20)?,
            key_commit: f.fixed(21)?,
            body: body.to_vec(),
            release_epoch: f.uint(23)?,
            suite: f.uint(24)?,
            rcpts_sealed,
            attachments: attachment_infos_from(f.array(26)?, 26, f)?,
            wraps: f.fixed(27)?,
        })
    }
}

/// One recipient's key material, sealed inside the recipient list to the
/// destination node (§11.3 step 5). Holds the escrowed key halves, so they
/// are wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientEntry {
    pub mailbox: MailboxId,
    /// Key id of the recipient's identity key.
    pub uik: Kid,
    /// Key id of the MEK public key K1 was sealed to (design v1.3 §11.3
    /// step 5; alg 0x02 in suite 1, 0x03 in suite 2).
    pub mek: Kid,
    pub enc1: Vec<u8>,
    pub ct1: Vec<u8>,
    pub kw: [u8; 48],
    pub k2: [u8; 32],
    /// Only when the sender asked for certified read.
    pub k3: Option<[u8; 32]>,
}

impl Drop for RecipientEntry {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.k2);
        if let Some(k3) = self.k3.as_mut() {
            zeroize::Zeroize::zeroize(k3);
        }
    }
}

impl fmt::Debug for RecipientEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientEntry")
            .field("mailbox", &self.mailbox)
            .field("uik", &self.uik)
            .field("mek", &self.mek)
            .field("k2", &"[redacted]")
            .field("k3", &self.k3.map(|_| "[redacted]"))
            .finish()
    }
}

impl RecipientEntry {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.mailbox.0)
            .put(1, self.uik.0)
            .put(2, self.mek.0)
            .put(3, self.enc1.clone())
            .put(4, self.ct1.clone())
            .put(5, self.kw)
            .put(6, self.k2)
            .put_opt(7, self.k3);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3, 4, 5, 6, 7], f.limits())?;
        Ok(Self {
            mailbox: MailboxId(m.fixed(0)?),
            uik: Kid(m.fixed(1)?),
            mek: Kid(m.fixed(2)?),
            enc1: m.bytes(3)?.to_vec(),
            ct1: m.bytes(4)?.to_vec(),
            kw: m.fixed(5)?,
            k2: m.fixed(6)?,
            k3: m.opt_fixed(7)?,
        })
    }
}

/// The CBOR array of recipient entries for one destination, before padding.
pub fn recipient_list_value(entries: &[RecipientEntry]) -> Value {
    Value::Array(entries.iter().map(RecipientEntry::to_value).collect())
}

/// Parses a decoded recipient list (a CBOR array of entries). Mailboxes
/// must be distinct.
pub fn recipient_list_from(
    v: &Value,
    limits: &crate::params::Limits,
) -> Result<Vec<RecipientEntry>, FormatError> {
    let empty = Map::new();
    let f = Fields::new(&empty, &[], limits)?;
    // Sized once: a vector that grows moves its entries, and the escrowed
    // key halves of the moved-from copies would stay in freed memory (an
    // entry wipes only itself on drop).
    let raw = as_array(v, 0)?;
    let mut entries = Vec::with_capacity(raw.len());
    for e in raw {
        entries.push(RecipientEntry::from_value(e, 0, &f)?);
    }
    let mut mailboxes: Vec<_> = entries.iter().map(|e| e.mailbox).collect();
    mailboxes.sort();
    if mailboxes.is_empty() || mailboxes.windows(2).any(|w| w[0] == w[1]) {
        return Err(FormatError::Invalid {
            key: 0,
            why: "a recipient list names distinct mailboxes, at least one",
        });
    }
    Ok(entries)
}

/// One sealed recipient list of a Submission (design v1.3 §11.3 step 10):
/// `{0: node_id, 1: release_epoch, 2: suite, 3: [enc, ct], 4: wraps,
/// 5: wrap_hashes}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionDest {
    pub node: NodeId,
    pub release_epoch: u64,
    pub suite: u64,
    pub rcpts_sealed: Sealed,
    /// The list's wrap commitment over `wrap_hashes`.
    pub wraps: [u8; 32],
    /// The wrap hash of every entry of the list, in ascending byte order.
    pub wrap_hashes: Vec<[u8; 32]>,
}

impl SubmissionDest {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.node.0)
            .put(1, self.release_epoch)
            .put(2, self.suite)
            .put(3, self.rcpts_sealed.to_value())
            .put(4, self.wraps)
            .put(5, fixed_list_value(&self.wrap_hashes));
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let limits = f.limits();
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3, 4, 5], limits)?;
        let rcpts_sealed = Sealed::from_value(m.value(3)?, 3)?;
        if rcpts_sealed.len() > limits.max_rcpts_sealed {
            return Err(FormatError::Invalid {
                key,
                why: "sealed recipient list longer than max_rcpts_sealed",
            });
        }
        // A list holds fewer entries than it has 32-byte pieces.
        let wrap_hashes: Vec<[u8; 32]> = m.fixed_list(5, limits.max_rcpts_sealed / 32)?;
        if wrap_hashes.is_empty() || wrap_hashes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(FormatError::Invalid {
                key,
                why: "wrap_hashes must be distinct, at least one, in ascending order",
            });
        }
        Ok(Self {
            node: Kid(m.fixed(0)?),
            release_epoch: m.uint(1)?,
            suite: m.uint(2)?,
            rcpts_sealed,
            wraps: m.fixed(4)?,
            wrap_hashes,
        })
    }

    /// The CBOR array of destinations, as Submission key 4 and Sent-copy
    /// key 9 carry it (inline or as a chunked blob).
    pub fn list_value(dests: &[SubmissionDest]) -> Value {
        Value::Array(dests.iter().map(SubmissionDest::to_value).collect())
    }

    /// Parses a destination array, at most `max_submit_refs` long.
    pub fn list_from(v: &Value, key: u64, limits: &Limits) -> Result<Vec<Self>, FormatError> {
        let items = as_array(v, key)?;
        if items.is_empty() || items.len() > limits.max_submit_refs {
            return Err(FormatError::Invalid {
                key,
                why: "a submission has 1 to max_submit_refs sealed lists",
            });
        }
        let empty = Map::new();
        let f = Fields::new(&empty, &[], limits)?;
        items
            .iter()
            .map(|d| SubmissionDest::from_value(d, key, &f))
            .collect()
    }

    /// Parses the encoded destination array of a chunked blob.
    pub fn list_decode(bytes: &[u8], limits: &Limits) -> Result<Vec<Self>, FormatError> {
        // A blob of at most max_submit_refs lists, each within the sealed
        // list limit plus its wrap hashes and small fields.
        let cap = limits
            .max_submit_refs
            .saturating_mul(2 * limits.max_rcpts_sealed + 256);
        let v = crate::cbor::decode(bytes, cap)?;
        Self::list_from(&v, 4, limits)
    }

    /// The most bytes [`SubmissionDest::list_value`] can encode to for
    /// `lists` lists that each pass [`SubmissionDest::from_value`] under
    /// `limits`: every list at its largest (the sealed recipient list at
    /// `max_rcpts_sealed`, as many wrap hashes as that allows, every
    /// integer at its widest), plus room for the array headers.
    ///
    /// The origin stores the Submission's key-4 list re-encoded from what it
    /// parsed, so a Sent copy whose key 9 claims a larger `total` names no
    /// list that agrees with a Submit of `lists` destinations: the size is
    /// the server's own (design v1.4 §11.3, "Rebuilding the Envelopes").
    pub fn max_list_bytes(lists: usize, limits: &Limits) -> u64 {
        let largest = SubmissionDest {
            node: Kid([0xff; 32]),
            release_epoch: u64::MAX,
            suite: u64::MAX,
            rcpts_sealed: Sealed {
                enc: Vec::new(),
                ct: vec![0; limits.max_rcpts_sealed],
            },
            wraps: [0xff; 32],
            wrap_hashes: vec![[0xff; 32]; limits.max_rcpts_sealed / 32],
        };
        // `enc` and `ct` share max_rcpts_sealed: two byte-string headers of
        // at most 9 bytes each, where the one above counts 1 for `enc`.
        let one = crate::cbor::encode(&largest.to_value()).len() as u64 + 16;
        (lists as u64).saturating_mul(one).saturating_add(9)
    }
}

/// A chunked blob's reference: `{0: root, 1: count, 2: total}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobRef {
    pub root: [u8; 32],
    pub count: u64,
    pub total: u64,
}

impl BlobRef {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.root).put(1, self.count).put(2, self.total);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, limits: &Limits) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2], limits)?;
        let blob = Self {
            root: m.fixed(0)?,
            count: m.uint(1)?,
            total: m.uint(2)?,
        };
        if blob.count == 0 || blob.total == 0 || blob.count > blob.total {
            return Err(FormatError::Invalid {
                key,
                why: "a chunked blob has at least one chunk and one byte per chunk",
            });
        }
        Ok(blob)
    }
}

/// A Submission's destinations: inline, or uploaded as a chunked blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionDests {
    Inline(Vec<SubmissionDest>),
    /// The CBOR `dests` array uploaded as a chunked blob.
    Chunked(BlobRef),
}

/// `{0: mek, 1: enc, 2: ct}`: the sender's own copy of the CEK and wrap
/// seed, sealed to its own MEK, which `mek` names by key id (design v1.4
/// §11.3 step 10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCopy {
    pub mek: Kid,
    pub sealed: Sealed,
}

/// The Submission payload (op 23). Not a statement: its Submit is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submission {
    pub submit: SignedObject,
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    pub sealed_body: Vec<u8>,
    pub dests: SubmissionDests,
    pub self_copy: SelfCopy,
    pub attachments: Vec<AttachmentInfo>,
    pub prio: u8,
    pub ttl: u64,
}

impl Submission {
    pub fn to_value(&self) -> Value {
        let dests = match &self.dests {
            SubmissionDests::Inline(d) => SubmissionDest::list_value(d),
            SubmissionDests::Chunked(blob) => blob.to_value(),
        };
        let mut s = MapBuilder::new();
        s.put(0, self.self_copy.mek.0)
            .put(1, self.self_copy.sealed.enc.clone())
            .put(2, self.self_copy.sealed.ct.clone());
        let mut b = MapBuilder::new();
        b.put(0, self.submit.to_bytes())
            .put(1, self.body_salt)
            .put(2, self.key_commit)
            .put(3, self.sealed_body.clone())
            .put(4, dests)
            .put(5, s.build())
            .put(6, attachment_infos_value(&self.attachments))
            .put(7, self.prio)
            .put(8, self.ttl);
        Value::Map(b.build())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        crate::cbor::encode(&self.to_value())
    }

    pub fn decode(
        bytes: &[u8],
        limit: usize,
        limits: &crate::params::Limits,
    ) -> Result<Self, FormatError> {
        let v = crate::cbor::decode(bytes, limit)?;
        let f = Fields::nested(&v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8], limits)?;
        let submit = f.signed(0)?;
        if submit.t() != ObjectType::Submit {
            return Err(FormatError::Invalid {
                key: 0,
                why: "not a Submit statement",
            });
        }
        let dests = match f.value(4)? {
            v @ Value::Array(_) => {
                SubmissionDests::Inline(SubmissionDest::list_from(v, 4, limits)?)
            }
            other => SubmissionDests::Chunked(BlobRef::from_value(other, 4, limits)?),
        };
        let sealed_body = f.bytes(3)?;
        if sealed_body.len() > limits.inline_body_max {
            return Err(FormatError::Invalid {
                key: 3,
                why: "sealed body longer than inline_body_max",
            });
        }
        let attachments = attachment_infos_from(f.array(6)?, 6, &f)?;
        if let SubmissionDests::Inline(d) = &dests
            && d.len() + attachments.len() > limits.max_submit_refs
        {
            return Err(FormatError::Invalid {
                key: 6,
                why: "more sealed lists and attachments than max_submit_refs",
            });
        }
        let s = Fields::nested(f.value(5)?, Some(5), &[0, 1, 2], limits)?;
        Ok(Self {
            submit,
            body_salt: f.fixed(1)?,
            key_commit: f.fixed(2)?,
            sealed_body: sealed_body.to_vec(),
            dests,
            self_copy: SelfCopy {
                mek: Kid(s.fixed(0)?),
                sealed: Sealed {
                    enc: s.bytes(1)?.to_vec(),
                    ct: s.bytes(2)?.to_vec(),
                },
            },
            attachments,
            prio: check_prio(f.uint(7)?, 7)?,
            ttl: f.uint(8)?,
        })
    }
}

/// The body of an incoming-mail entry (mailbox log kind 1, §12.1): what a
/// recipient device needs to check, acknowledge and open one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingMail {
    pub accept: SignedObject,
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    pub sealed_body: Vec<u8>,
    /// Key id of the MEK K1 was sealed to (design v1.3 §12.1).
    pub mek: Kid,
    pub enc1: Vec<u8>,
    pub ct1: Vec<u8>,
    pub kw: [u8; 48],
    pub attachments: Vec<AttachmentInfo>,
    pub k3_required: bool,
    pub origin: NodeId,
    /// `SHA-256("MM1-K2" ‖ k2)` of the escrowed K2.
    pub h2: [u8; 32],
    /// `SHA-256("MM1-K3" ‖ k3)`, present exactly with certified read.
    pub h3: Option<[u8; 32]>,
}

impl IncomingMail {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.accept.to_bytes())
            .put(1, self.body_salt)
            .put(2, self.key_commit)
            .put(3, self.sealed_body.clone())
            .put(4, self.mek.0)
            .put(5, self.enc1.clone())
            .put(6, self.ct1.clone())
            .put(7, self.kw)
            .put(8, attachment_infos_value(&self.attachments))
            .put(9, self.k3_required)
            .put(10, self.origin.0)
            .put(11, self.h2)
            .put_nullable(12, self.h3);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, limits: &crate::params::Limits) -> Result<Self, FormatError> {
        let f = Fields::nested(v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], limits)?;
        let accept = f.signed(0)?;
        if accept.t() != ObjectType::AcceptReceipt {
            return Err(FormatError::Invalid {
                key: 0,
                why: "not an AcceptReceipt",
            });
        }
        Ok(Self {
            accept,
            body_salt: f.fixed(1)?,
            key_commit: f.fixed(2)?,
            sealed_body: f.bytes(3)?.to_vec(),
            mek: Kid(f.fixed(4)?),
            enc1: f.bytes(5)?.to_vec(),
            ct1: f.bytes(6)?.to_vec(),
            kw: f.fixed(7)?,
            attachments: attachment_infos_from(f.array(8)?, 8, &f)?,
            k3_required: f.bool(9)?,
            origin: Kid(f.fixed(10)?),
            h2: f.fixed(11)?,
            h3: f.null_fixed(12)?,
        })
    }
}

/// The body of a Sent-copy entry (mailbox log kind 6, design v1.4 §12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentCopy {
    pub msg_id: MessageId,
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    pub sealed_body: Vec<u8>,
    /// Key id of the own MEK the self copy is sealed to.
    pub mek: Kid,
    pub sealed: Sealed,
    pub attachments: Vec<AttachmentInfo>,
    pub submission_receipt: Oid,
    /// The Submission's key-4 list as a chunked blob. The origin writes it
    /// and nobody signs it: a device checks it against the Submit before
    /// using it (§11.3 "Rebuilding the Envelopes").
    pub dests: BlobRef,
}

impl SentCopy {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.msg_id.0)
            .put(1, self.body_salt)
            .put(2, self.key_commit)
            .put(3, self.sealed_body.clone())
            .put(4, self.mek.0)
            .put(5, self.sealed.enc.clone())
            .put(6, self.sealed.ct.clone())
            .put(7, attachment_infos_value(&self.attachments))
            .put(8, self.submission_receipt.0)
            .put(9, self.dests.to_value());
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, limits: &crate::params::Limits) -> Result<Self, FormatError> {
        let f = Fields::nested(v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], limits)?;
        Ok(Self {
            msg_id: MessageId(f.fixed(0)?),
            body_salt: f.fixed(1)?,
            key_commit: f.fixed(2)?,
            sealed_body: f.bytes(3)?.to_vec(),
            mek: Kid(f.fixed(4)?),
            sealed: Sealed {
                enc: f.bytes(5)?.to_vec(),
                ct: f.bytes(6)?.to_vec(),
            },
            attachments: attachment_infos_from(f.array(7)?, 7, &f)?,
            submission_receipt: Oid(f.fixed(8)?),
            dests: BlobRef::from_value(f.value(9)?, 9, limits)?,
        })
    }
}

/// Reads a list of fixed-size ids from an array value (helper for callers
/// outside this module).
pub fn fixed_ids_from<const N: usize>(v: &Value, key: u64) -> Result<Vec<[u8; N]>, FormatError> {
    as_array(v, key)?.iter().map(|i| as_fixed(i, key)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list at the limits, with `enc` and `ct` split so both byte-string
    /// headers are wide, still parses and encodes within
    /// [`SubmissionDest::max_list_bytes`].
    #[test]
    fn max_list_bytes_bounds_every_list_that_parses() {
        let limits = Limits::default();
        let widest = SubmissionDest {
            node: Kid([1; 32]),
            release_epoch: u64::MAX,
            suite: u64::MAX,
            rcpts_sealed: Sealed {
                enc: vec![2; 300],
                ct: vec![3; limits.max_rcpts_sealed - 300],
            },
            wraps: [4; 32],
            wrap_hashes: (0..limits.max_rcpts_sealed / 32)
                .map(|i| {
                    let mut h = [5; 32];
                    h[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    h
                })
                .collect(),
        };
        for lists in [1, 2, 8, limits.max_submit_refs] {
            let dests = vec![widest.clone(); lists];
            let bytes = crate::cbor::encode(&SubmissionDest::list_value(&dests));
            let v = crate::cbor::decode(&bytes, usize::MAX).unwrap();
            assert_eq!(
                SubmissionDest::list_from(&v, 4, &limits).unwrap().len(),
                lists
            );
            let bound = SubmissionDest::max_list_bytes(lists, &limits);
            assert!(bytes.len() as u64 <= bound, "{} > {bound}", bytes.len());
            // Tight enough to tell a size claim from a real list: within a
            // few bytes a list.
            assert!(bound - bytes.len() as u64 <= 32 * lists as u64 + 9);
        }
        // One list is far below what a Pull carries inline, so a claim of a
        // larger key 9 for a one-destination message is never true.
        assert!(SubmissionDest::max_list_bytes(1, &limits) < 16 * 1024);
    }
}
