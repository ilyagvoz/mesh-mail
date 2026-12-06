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
        if !parts.iter().any(|p| p.mime == MIME_TEXT_PLAIN) {
            return Err(FormatError::Invalid {
                key: 25,
                why: "the text/plain part is required",
            });
        }
        let attachments = f
            .array(26)?
            .iter()
            .map(|v| AttachmentRef::from_value(v, 26, f))
            .collect::<Result<Vec<_>, _>>()?;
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
            .put(23, self.ttl);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let dests: Vec<NodeId> = f
            .fixed_list::<32>(17, usize::MAX)?
            .into_iter()
            .map(Kid)
            .collect();
        if dests.is_empty() {
            return Err(FormatError::Invalid {
                key: 17,
                why: "a submission names at least one destination",
            });
        }
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            dests,
            rcpt_count: f.uint(18)?,
            rcpt_digest: f.fixed(19)?,
            size: f.uint(20)?,
            attachments: f.fixed_list(21, usize::MAX)?,
            prio: check_prio(f.uint(22)?, 22)?,
            ttl: f.uint(23)?,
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
        Ok(Self {
            root: m.fixed(0)?,
            count: m.uint(1)?,
            chunk_size: m.uint(2)?,
            total: m.uint(3)?,
        })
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
            .put(26, attachment_infos_value(&self.attachments));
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
    pub mek_epoch: u64,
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
            .field("mek_epoch", &self.mek_epoch)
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
            .put(2, self.mek_epoch)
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
            mek_epoch: m.uint(2)?,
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
    let entries = as_array(v, 0)?
        .iter()
        .map(|e| RecipientEntry::from_value(e, 0, &f))
        .collect::<Result<Vec<_>, _>>()?;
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

/// One destination of a Submission: `{0: node_id, 1: release_epoch,
/// 2: suite, 3: [enc, ct]}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionDest {
    pub node: NodeId,
    pub release_epoch: u64,
    pub suite: u64,
    pub rcpts_sealed: Sealed,
}

impl SubmissionDest {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.node.0)
            .put(1, self.release_epoch)
            .put(2, self.suite)
            .put(3, self.rcpts_sealed.to_value());
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, key: u64, f: &Fields<'_>) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(key), &[0, 1, 2, 3], f.limits())?;
        Ok(Self {
            node: Kid(m.fixed(0)?),
            release_epoch: m.uint(1)?,
            suite: m.uint(2)?,
            rcpts_sealed: Sealed::from_value(m.value(3)?, 3)?,
        })
    }
}

/// A Submission's destinations: inline, or uploaded as a chunked blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmissionDests {
    Inline(Vec<SubmissionDest>),
    /// `{0: root, 1: count, 2: total}`.
    Chunked {
        root: [u8; 32],
        count: u64,
        total: u64,
    },
}

/// `{0: mek_epoch, 1: enc, 2: ct}`: the sender's own copy of the CEK and
/// wrap seed, sealed to its own MEK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCopy {
    pub mek_epoch: u64,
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
            SubmissionDests::Inline(d) => {
                Value::Array(d.iter().map(SubmissionDest::to_value).collect())
            }
            SubmissionDests::Chunked { root, count, total } => {
                let mut b = MapBuilder::new();
                b.put(0, *root).put(1, *count).put(2, *total);
                Value::Map(b.build())
            }
        };
        let mut s = MapBuilder::new();
        s.put(0, self.self_copy.mek_epoch)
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
            Value::Array(items) => SubmissionDests::Inline(
                items
                    .iter()
                    .map(|d| SubmissionDest::from_value(d, 4, &f))
                    .collect::<Result<_, _>>()?,
            ),
            other => {
                let m = Fields::nested(other, Some(4), &[0, 1, 2], limits)?;
                SubmissionDests::Chunked {
                    root: m.fixed(0)?,
                    count: m.uint(1)?,
                    total: m.uint(2)?,
                }
            }
        };
        let s = Fields::nested(f.value(5)?, Some(5), &[0, 1, 2], limits)?;
        Ok(Self {
            submit,
            body_salt: f.fixed(1)?,
            key_commit: f.fixed(2)?,
            sealed_body: f.bytes(3)?.to_vec(),
            dests,
            self_copy: SelfCopy {
                mek_epoch: s.uint(0)?,
                sealed: Sealed {
                    enc: s.bytes(1)?.to_vec(),
                    ct: s.bytes(2)?.to_vec(),
                },
            },
            attachments: attachment_infos_from(f.array(6)?, 6, &f)?,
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
    pub mek_epoch: u64,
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
            .put(4, self.mek_epoch)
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
            mek_epoch: f.uint(4)?,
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

/// The body of a Sent-copy entry (mailbox log kind 6, §12.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentCopy {
    pub msg_id: MessageId,
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    pub sealed_body: Vec<u8>,
    pub mek_epoch: u64,
    pub sealed: Sealed,
    pub attachments: Vec<AttachmentInfo>,
    pub submission_receipt: Oid,
}

impl SentCopy {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.msg_id.0)
            .put(1, self.body_salt)
            .put(2, self.key_commit)
            .put(3, self.sealed_body.clone())
            .put(4, self.mek_epoch)
            .put(5, self.sealed.enc.clone())
            .put(6, self.sealed.ct.clone())
            .put(7, attachment_infos_value(&self.attachments))
            .put(8, self.submission_receipt.0);
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, limits: &crate::params::Limits) -> Result<Self, FormatError> {
        let f = Fields::nested(v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8], limits)?;
        Ok(Self {
            msg_id: MessageId(f.fixed(0)?),
            body_salt: f.fixed(1)?,
            key_commit: f.fixed(2)?,
            sealed_body: f.bytes(3)?.to_vec(),
            mek_epoch: f.uint(4)?,
            sealed: Sealed {
                enc: f.bytes(5)?.to_vec(),
                ct: f.bytes(6)?.to_vec(),
            },
            attachments: attachment_infos_from(f.array(7)?, 7, &f)?,
            submission_receipt: Oid(f.fixed(8)?),
        })
    }
}

/// Reads a list of fixed-size ids from an array value (helper for callers
/// outside this module).
pub fn fixed_ids_from<const N: usize>(v: &Value, key: u64) -> Result<Vec<[u8; N]>, FormatError> {
    as_array(v, key)?.iter().map(|i| as_fixed(i, key)).collect()
}
