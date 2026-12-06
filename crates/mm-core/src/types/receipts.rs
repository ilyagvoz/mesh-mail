//! Receipts (design §10.4, §11.3–§11.7): the statements that make up one
//! message's evidence chain, bounces, stamps, receipt envelopes and grants.

use crate::cbor::{Map, MapBuilder, Value};
use crate::ids::{Eid, Kid, MailboxId, MessageId, NodeId, Oid};
use crate::object::{
    Body, Fields, FormatError, ObjectType, SignedObject, as_array, as_bytes, fixed_list_value,
};
use crate::params::Limits;
use crate::types::mail::Sealed;

/// Most eids in one CustodyReceipt.
pub const MAX_CUSTODY_EIDS: usize = 64;
/// Most items in one ReceiptEnvelope.
pub const MAX_RECEIPT_ITEMS: usize = 32;
/// Most ReleaseReceipts a status-3 receipt embeds: two per `which`
/// (design v1.4 §11.5 key 22).
pub const MAX_EMBEDDED_RELEASES: usize = 4;
/// The highest Bounce reason (13, commitment mismatch, design v1.3).
pub const MAX_BOUNCE_REASON: u64 = 13;

/// SubmissionReceipt (t = 33), signed by the origin node: the send receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionReceipt {
    /// The `oid` of the Submit statement.
    pub submit: Oid,
    pub msg_id: MessageId,
    pub eids: Vec<Eid>,
    pub sender_mailbox: MailboxId,
    pub device: Kid,
    /// The header `hlc` of every Envelope this receipt lists (design v1.3
    /// §11.3 origin step 7), so the sender's device can rebuild them.
    pub envelope_hlc: u64,
}

impl Body for SubmissionReceipt {
    const TYPE: ObjectType = ObjectType::SubmissionReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        let eids: Vec<[u8; 32]> = self.eids.iter().map(|e| e.0).collect();
        b.put(16, self.submit.0)
            .put(17, self.msg_id.0)
            .put(18, fixed_list_value(&eids))
            .put(19, self.sender_mailbox.0)
            .put(20, self.device.0)
            .put(21, self.envelope_hlc);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let eids: Vec<Eid> = f
            .fixed_list::<32>(18, f.limits().max_submit_refs)?
            .into_iter()
            .map(Oid)
            .collect();
        if eids.is_empty() {
            return Err(FormatError::Invalid {
                key: 18,
                why: "a submission makes at least one Envelope",
            });
        }
        Ok(Self {
            submit: Oid(f.fixed(16)?),
            msg_id: MessageId(f.fixed(17)?),
            eids,
            sender_mailbox: MailboxId(f.fixed(19)?),
            device: Kid(f.fixed(20)?),
            envelope_hlc: f.uint(21)?,
        })
    }
}

/// CustodyReceipt (t = 34), signed by the node that took custody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyReceipt {
    pub eids: Vec<Eid>,
    /// The node custody was taken from.
    pub from: NodeId,
}

impl Body for CustodyReceipt {
    const TYPE: ObjectType = ObjectType::CustodyReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        let eids: Vec<[u8; 32]> = self.eids.iter().map(|e| e.0).collect();
        b.put(16, fixed_list_value(&eids)).put(17, self.from.0);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        Ok(Self {
            eids: f
                .fixed_list::<32>(16, MAX_CUSTODY_EIDS)?
                .into_iter()
                .map(Oid)
                .collect(),
            from: Kid(f.fixed(17)?),
        })
    }
}

/// AcceptReceipt (t = 35), signed by the destination node on filing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptReceipt {
    pub eid: Eid,
    pub msg_id: MessageId,
    pub mailbox: MailboxId,
    /// `SHA-256(mek ‖ enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])` (design v1.3 §11.4).
    pub wrap_hash: [u8; 32],
    pub origin: NodeId,
    pub envelope_hlc: u64,
    pub mailbox_seq: u64,
}

impl Body for AcceptReceipt {
    const TYPE: ObjectType = ObjectType::AcceptReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.eid.0)
            .put(17, self.msg_id.0)
            .put(18, self.mailbox.0)
            .put(19, self.wrap_hash)
            .put(20, self.origin.0)
            .put(21, self.envelope_hlc)
            .put(22, self.mailbox_seq);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        Ok(Self {
            eid: Oid(f.fixed(16)?),
            msg_id: MessageId(f.fixed(17)?),
            mailbox: MailboxId(f.fixed(18)?),
            wrap_hash: f.fixed(19)?,
            origin: Kid(f.fixed(20)?),
            envelope_hlc: f.uint(21)?,
            mailbox_seq: f.uint(22)?,
        })
    }
}

/// DeliveryReceipt (t = 36), signed by the recipient device before it can
/// decrypt: "my device has received the sealed message `msg_id`".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryReceipt {
    pub msg_id: MessageId,
    /// The `oid` of the AcceptReceipt.
    pub accept: Oid,
    pub mailbox: MailboxId,
    pub wrap_hash: [u8; 32],
    pub nonce: [u8; 16],
}

impl Body for DeliveryReceipt {
    const TYPE: ObjectType = ObjectType::DeliveryReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.msg_id.0)
            .put(17, self.accept.0)
            .put(18, self.mailbox.0)
            .put(19, self.wrap_hash)
            .put(20, self.nonce);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            accept: Oid(f.fixed(17)?),
            mailbox: MailboxId(f.fixed(18)?),
            wrap_hash: f.fixed(19)?,
            nonce: f.fixed(20)?,
        })
    }
}

/// Which key half a grant releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Which {
    /// K2, released against a DeliveryReceipt.
    K2 = 2,
    /// K3, released against a status-2 ReadReceipt (certified read).
    K3 = 3,
}

impl Which {
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            2 => Some(Self::K2),
            3 => Some(Self::K3),
            _ => None,
        }
    }
}

/// ReleaseReceipt (t = 37), signed by the recipient's home node when it
/// releases K2 (or K3) to a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseReceipt {
    /// The DeliveryReceipt's `oid` for K2; the status-2 ReadReceipt's `oid`
    /// for K3.
    pub predecessor: Oid,
    pub msg_id: MessageId,
    pub mailbox: MailboxId,
    pub device: Kid,
    pub wrap_hash: [u8; 32],
    /// `SHA-256(enc ‖ ct)` of the grant.
    pub grant_hash: [u8; 32],
    pub which: Which,
    /// The DeviceCert whose KEM key the grant is sealed to (key 23,
    /// design v1.4 row 31): the one the node chose at the delivery's first
    /// release, carried in both the which-2 and the which-3 receipt.
    pub cert: SignedObject,
}

impl Body for ReleaseReceipt {
    const TYPE: ObjectType = ObjectType::ReleaseReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.predecessor.0)
            .put(17, self.msg_id.0)
            .put(18, self.mailbox.0)
            .put(19, self.device.0)
            .put(20, self.wrap_hash)
            .put(21, self.grant_hash)
            .put(22, self.which as u8)
            .put(23, self.cert.to_bytes());
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let cert = f.signed(23)?;
        if cert.t() != ObjectType::DeviceCert {
            return Err(FormatError::Invalid {
                key: 23,
                why: "key 23 holds a DeviceCert",
            });
        }
        Ok(Self {
            predecessor: Oid(f.fixed(16)?),
            msg_id: MessageId(f.fixed(17)?),
            mailbox: MailboxId(f.fixed(18)?),
            device: Kid(f.fixed(19)?),
            wrap_hash: f.fixed(20)?,
            grant_hash: f.fixed(21)?,
            which: Which::from_code(f.uint(22)?).ok_or(FormatError::Invalid {
                key: 22,
                why: "which must be 2 or 3",
            })?,
            cert,
        })
    }
}

/// A read receipt's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ReadStatus {
    Displayed = 1,
    CertifiedOpen = 2,
    Rejected = 3,
    Declined = 4,
}

impl ReadStatus {
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Displayed,
            2 => Self::CertifiedOpen,
            3 => Self::Rejected,
            4 => Self::Declined,
            _ => return None,
        })
    }
}

/// Status-3 reason codes (design §11.5). Codes 1–3 are sent before the
/// device signs any DeliveryReceipt; 4–10 after.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RejectCode {
    /// The AcceptReceipt does not verify or names another mailbox, `msg_id`
    /// does not recompute, the wrap hash differs, or `h3` and `k3_required`
    /// disagree.
    EntryInvalid = 1,
    /// K1 does not open.
    K1DoesNotOpen = 2,
    /// The device does not hold the private key of the MEK that `mek`
    /// names.
    MekNotHeld = 3,
    /// A granted K2 or K3 does not match `h2`/`h3`, or the grant is wrong.
    GrantMismatch = 4,
    /// `kw` does not open.
    KwDoesNotOpen = 5,
    /// `key_commit` does not match.
    KeyCommitMismatch = 6,
    /// The body does not decrypt, unpad, decompress or decode.
    BodyInvalid = 7,
    /// The sender's certificates, current-UIK or revocation checks fail.
    SenderCertInvalid = 8,
    /// The Message signature does not verify.
    BadSignature = 9,
    /// The recipient is not in `to`, `cc` or `bcc`.
    NotAddressed = 10,
}

impl RejectCode {
    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::EntryInvalid,
            2 => Self::K1DoesNotOpen,
            3 => Self::MekNotHeld,
            4 => Self::GrantMismatch,
            5 => Self::KwDoesNotOpen,
            6 => Self::KeyCommitMismatch,
            7 => Self::BodyInvalid,
            8 => Self::SenderCertInvalid,
            9 => Self::BadSignature,
            10 => Self::NotAddressed,
            _ => return None,
        })
    }

    /// Whether a device sends this code before signing a DeliveryReceipt.
    pub fn before_delivery(self) -> bool {
        (self as u8) <= 3
    }
}

/// ReadReceipt (t = 38), signed by the recipient device.
///
/// The pairing rules of §11.5 are not enforced when decoding: a receipt
/// that breaks them is still stamped and filed, and the verifier lists it
/// as malformed. [`ReadReceipt::well_formed`] checks the rules that need
/// nothing but the receipt; the evidence checker adds those that need its
/// AcceptReceipt and signer (the embedded receipts' mailbox and device).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadReceipt {
    pub msg_id: MessageId,
    /// The inner Message's `oid`, when the device has it.
    pub message: Option<Oid>,
    /// This device's DeliveryReceipt.
    pub delivery: Option<Oid>,
    pub status: ReadStatus,
    /// Status 3 only: the raw reason code.
    pub reason: Option<u64>,
    /// Status 3 only: the AcceptReceipt of the entry it rejects.
    pub accept: Option<Oid>,
    /// Status 3 after delivery only (key 22, design v1.3): the
    /// ReleaseReceipts that came with the grants this device received for
    /// this message, up to two per `which`.
    pub releases: Option<Vec<SignedObject>>,
}

impl ReadReceipt {
    /// The embedded ReleaseReceipts' bodies (their signatures are the
    /// verifier's to check).
    pub fn release_bodies(&self, limits: &Limits) -> Result<Vec<ReleaseReceipt>, FormatError> {
        self.releases
            .iter()
            .flatten()
            .map(|r| r.parse::<ReleaseReceipt>(limits).map(|s| s.body))
            .collect()
    }

    /// Checks the §11.5 rules that need nothing but the receipt; the error
    /// says which one it breaks.
    ///
    /// A status-3 receipt needs keys 20 and 21 and a code other than 0.
    /// Codes 1–3 have neither key 18 nor key 22; codes 4–10 have key 18;
    /// codes 5–10 embed the which-2 ReleaseReceipt. For a code this build
    /// does not know, key 18 alone gives the stage and key 22 is optional.
    /// Key 22 appears only after delivery, holds at most two receipts per
    /// `which`, each for this `msg_id`, and a which-2 receipt names key 18
    /// as its predecessor. Other statuses carry none of keys 20–22.
    pub fn well_formed(&self, limits: &Limits) -> Result<(), &'static str> {
        let rejected = self.status == ReadStatus::Rejected;
        if !rejected {
            let message_ok = match self.status {
                ReadStatus::Displayed => self.message.is_some(),
                _ => self.message.is_none(),
            };
            if !message_ok
                || self.delivery.is_none()
                || self.reason.is_some()
                || self.accept.is_some()
                || self.releases.is_some()
            {
                return Err("breaks the pairing rules of its status");
            }
            return Ok(());
        }
        let (Some(code), Some(_)) = (self.reason, self.accept) else {
            return Err("a rejection without its reason code or AcceptReceipt");
        };
        if code == 0 {
            return Err("reason code 0 is invalid");
        }
        let known = RejectCode::from_code(code);
        if let Some(c) = known
            && c.before_delivery() != self.delivery.is_none()
        {
            return Err("codes 1-3 have no DeliveryReceipt and codes 4-10 have one");
        }
        if self.delivery.is_none() && self.releases.is_some() {
            return Err("a rejection before delivery embeds ReleaseReceipts");
        }
        let bodies = self
            .release_bodies(limits)
            .map_err(|_| "an embedded ReleaseReceipt is malformed")?;
        let count = |w: Which| bodies.iter().filter(|r| r.which == w).count();
        if count(Which::K2) > 2 || count(Which::K3) > 2 {
            return Err("more than two embedded ReleaseReceipts for one which");
        }
        if bodies.iter().any(|r| r.msg_id != self.msg_id) {
            return Err("an embedded ReleaseReceipt names another message");
        }
        if bodies
            .iter()
            .any(|r| r.which == Which::K2 && Some(r.predecessor) != self.delivery)
        {
            return Err("an embedded which-2 ReleaseReceipt names another DeliveryReceipt");
        }
        if known.is_some_and(|c| (c as u8) >= 5) && count(Which::K2) == 0 {
            return Err("codes 5-10 embed the which-2 ReleaseReceipt");
        }
        Ok(())
    }

    /// The known reason code of a status-3 receipt.
    pub fn reject_code(&self) -> Option<RejectCode> {
        self.reason.and_then(RejectCode::from_code)
    }
}

impl Body for ReadReceipt {
    const TYPE: ObjectType = ObjectType::ReadReceipt;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.msg_id.0)
            .put_nullable(17, self.message.map(|o| o.0))
            .put_nullable(18, self.delivery.map(|o| o.0))
            .put(19, self.status as u8)
            .put_opt(20, self.reason)
            .put_opt(21, self.accept.map(|o| o.0))
            .put_opt(
                22,
                self.releases.as_ref().map(|rs| {
                    Value::Array(rs.iter().map(|r| Value::Bytes(r.to_bytes())).collect())
                }),
            );
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let releases = match f.opt_array(22)? {
            None => None,
            Some(items) => {
                if items.len() > MAX_EMBEDDED_RELEASES {
                    return Err(FormatError::Invalid {
                        key: 22,
                        why: "more than four embedded ReleaseReceipts",
                    });
                }
                let mut out = Vec::with_capacity(items.len());
                for v in items {
                    let obj = SignedObject::decode(as_bytes(v, 22)?, f.limits())?;
                    if obj.t() != ObjectType::ReleaseReceipt {
                        return Err(FormatError::Invalid {
                            key: 22,
                            why: "key 22 holds ReleaseReceipts only",
                        });
                    }
                    out.push(obj);
                }
                Some(out)
            }
        };
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            message: f.null_fixed(17)?.map(Oid),
            delivery: f.null_fixed(18)?.map(Oid),
            status: ReadStatus::from_code(f.uint(19)?).ok_or(FormatError::Invalid {
                key: 19,
                why: "status must be 1 to 4",
            })?,
            reason: f.opt_uint(20)?,
            accept: f.opt_fixed(21)?.map(Oid),
            releases,
        })
    }
}

/// A Stamp's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StampKind {
    /// Time evidence for a read receipt (capsule or clear receipt).
    Receipt = 1,
    /// Time of a user, device or key-bundle revocation.
    Revocation = 2,
}

/// Stamp (t = 41), signed by a home node: independent time evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// SHA-256 of the capsule or receipt bytes (kind 1), or the revocation's
    /// `oid` (kind 2).
    pub digest: [u8; 32],
    /// Kind 1 only.
    pub msg_id: Option<MessageId>,
    pub mailbox: MailboxId,
    pub kind: StampKind,
}

impl Body for Stamp {
    const TYPE: ObjectType = ObjectType::Stamp;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.digest)
            .put_nullable(17, self.msg_id.map(|m| m.0))
            .put(18, self.mailbox.0)
            .put(19, self.kind as u8);
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let kind = match f.uint(19)? {
            1 => StampKind::Receipt,
            2 => StampKind::Revocation,
            _ => {
                return Err(FormatError::Invalid {
                    key: 19,
                    why: "stamp kind must be 1 or 2",
                });
            }
        };
        let msg_id = f.null_fixed(17)?.map(MessageId);
        if (kind == StampKind::Receipt) != msg_id.is_some() {
            return Err(FormatError::Invalid {
                key: 17,
                why: "msg_id is set exactly on kind-1 stamps",
            });
        }
        Ok(Self {
            digest: f.fixed(16)?,
            msg_id,
            mailbox: MailboxId(f.fixed(18)?),
            kind,
        })
    }
}

/// Bounce (t = 40), signed by the destination or origin node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bounce {
    pub msg_id: MessageId,
    pub eid: Eid,
    pub mailbox: Option<MailboxId>,
    /// 1 TTL expired … 13 commitment mismatch (§11.7).
    pub reason: u64,
    pub detail: Map,
}

impl Body for Bounce {
    const TYPE: ObjectType = ObjectType::Bounce;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.msg_id.0)
            .put(17, self.eid.0)
            .put_nullable(18, self.mailbox.map(|m| m.0))
            .put(19, self.reason)
            .put(20, self.detail.clone());
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        let reason = f.uint(19)?;
        if !(1..=MAX_BOUNCE_REASON).contains(&reason) {
            return Err(FormatError::Invalid {
                key: 19,
                why: "bounce reason must be 1 to 13",
            });
        }
        let mailbox = f.null_fixed(18)?.map(MailboxId);
        // Reason 13 answers a whole Envelope, of which nothing was filed
        // (§11.4 step 2, §11.7): it names no mailbox.
        if reason == 13 && mailbox.is_some() {
            return Err(FormatError::Invalid {
                key: 18,
                why: "a reason-13 bounce names no mailbox",
            });
        }
        Ok(Self {
            msg_id: MessageId(f.fixed(16)?),
            eid: Oid(f.fixed(17)?),
            mailbox,
            reason,
            detail: f.map(20)?.clone(),
        })
    }
}

/// What a ReceiptItem carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptItemKind {
    Statement = 1,
    ReadCapsule = 2,
    Bounce = 3,
}

/// One item of a ReceiptEnvelope: `{0: msg_id, 1: kind, 2: data,
/// 3: stamp / null, 4: mailbox / null}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptItem {
    pub msg_id: MessageId,
    pub kind: ReceiptItemKind,
    /// SignedObject bytes, or a read capsule (`enc ‖ ct`).
    pub data: Vec<u8>,
    pub stamp: Option<SignedObject>,
    pub mailbox: Option<MailboxId>,
}

impl ReceiptItem {
    pub fn to_value(&self) -> Value {
        let mut ib = MapBuilder::new();
        ib.put(0, self.msg_id.0)
            .put(1, self.kind as u8)
            .put(2, self.data.clone())
            .put_nullable(3, self.stamp.as_ref().map(SignedObject::to_bytes))
            .put_nullable(4, self.mailbox.map(|m| m.0));
        Value::Map(ib.build())
    }

    /// The CBOR array `I` of items that a ReceiptEnvelope seals.
    pub fn list_value(items: &[ReceiptItem]) -> Value {
        Value::Array(items.iter().map(ReceiptItem::to_value).collect())
    }

    /// Parses an opened item array of 1 to 32 items. An item that does not
    /// parse is dropped on its own, as one whose statement does not verify
    /// is (§11.7), so that one bad item does not void the others.
    pub fn list_from(v: &Value, limits: &Limits) -> Result<Vec<Self>, FormatError> {
        let raw = as_array(v, 21)?;
        if raw.is_empty() || raw.len() > MAX_RECEIPT_ITEMS {
            return Err(FormatError::Invalid {
                key: 21,
                why: "a receipt envelope holds 1 to 32 items",
            });
        }
        Ok(raw
            .iter()
            .filter_map(|v| Self::item_from(v, limits).ok())
            .collect())
    }

    /// Parses one item of an opened array.
    pub fn item_from(v: &Value, limits: &Limits) -> Result<Self, FormatError> {
        let m = Fields::nested(v, Some(21), &[0, 1, 2, 3, 4], limits)?;
        let kind = match m.uint(1)? {
            1 => ReceiptItemKind::Statement,
            2 => ReceiptItemKind::ReadCapsule,
            3 => ReceiptItemKind::Bounce,
            _ => {
                return Err(FormatError::Invalid {
                    key: 21,
                    why: "unknown receipt item kind",
                });
            }
        };
        Ok(ReceiptItem {
            msg_id: MessageId(m.fixed(0)?),
            kind,
            data: m.bytes(2)?.to_vec(),
            stamp: m.null_signed(3)?,
            mailbox: m.null_fixed(4)?.map(MailboxId),
        })
    }
}

/// ReceiptEnvelope (t = 39), signed by the forwarding node (design v1.4
/// §11.7): its items are sealed to the destination node's release key, so
/// relays read no receipt, mailbox or device. Key 22 names, in clear, the
/// Envelope whose acceptance this is, so relays can route by it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEnvelope {
    pub dest: NodeId,
    pub ttl: u64,
    /// The destination's NodeKeys epoch whose release key sealed `sealed`.
    pub release_epoch: u64,
    pub suite: u64,
    /// `HPKE-Seal(dest.release_pk, "MM1-RCPTENV" ‖ mesh ‖ dest ‖
    /// u32_be(epoch), "", I')`, `I'` the padded item array.
    pub sealed: Sealed,
    /// The `eid` of the filed Envelope this acceptance answers; `None` in
    /// every other ReceiptEnvelope.
    pub accepts: Option<Eid>,
}

/// The fixed `enc` length of a suite's KEM, for suites this format knows.
fn suite_enc_len(suite: u64) -> Option<usize> {
    match suite {
        1 => Some(32),
        2 => Some(1120),
        _ => None,
    }
}

impl Body for ReceiptEnvelope {
    const TYPE: ObjectType = ObjectType::ReceiptEnvelope;

    fn write_fields(&self, b: &mut MapBuilder) {
        b.put(16, self.dest.0)
            .put(17, self.ttl)
            .put(18, 0u8)
            .put(19, self.release_epoch)
            .put(20, self.suite)
            .put(21, self.sealed.to_value())
            .put_nullable(22, self.accepts.map(|e| e.0));
    }

    fn read_fields(f: &Fields<'_>) -> Result<Self, FormatError> {
        if f.uint(18)? != 0 {
            return Err(FormatError::Invalid {
                key: 18,
                why: "receipt envelopes always have priority 0",
            });
        }
        let suite = f.uint(20)?;
        let sealed = Sealed::from_value(f.value(21)?, 21)?;
        let limits = f.limits();
        // The padded items are at least min_padded_receipts, plus the tag.
        if suite_enc_len(suite) != Some(sealed.enc.len())
            || sealed.ct.len() < limits.min_padded_receipts + 16
            || sealed.len() > limits.max_envelope_bytes
        {
            return Err(FormatError::Invalid {
                key: 21,
                why: "sealed items do not fit the suite or the size limits",
            });
        }
        Ok(Self {
            dest: Kid(f.fixed(16)?),
            ttl: f.uint(17)?,
            release_epoch: f.uint(19)?,
            suite,
            sealed,
            accepts: f.null_fixed(22)?.map(Oid),
        })
    }
}

/// A release grant as the home node answers it:
/// `{0: msg_id, 1: mailbox, 2: which, 3: enc, 4: ct, 5: release}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub msg_id: MessageId,
    pub mailbox: MailboxId,
    pub which: Which,
    pub enc: Vec<u8>,
    pub ct: Vec<u8>,
    pub release: SignedObject,
}

impl Grant {
    pub fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put(0, self.msg_id.0)
            .put(1, self.mailbox.0)
            .put(2, self.which as u8)
            .put(3, self.enc.clone())
            .put(4, self.ct.clone())
            .put(5, self.release.to_bytes());
        Value::Map(b.build())
    }

    pub fn from_value(v: &Value, limits: &crate::params::Limits) -> Result<Self, FormatError> {
        let f = Fields::nested(v, None, &[0, 1, 2, 3, 4, 5], limits)?;
        let release = f.signed(5)?;
        if release.t() != ObjectType::ReleaseReceipt {
            return Err(FormatError::Invalid {
                key: 5,
                why: "not a ReleaseReceipt",
            });
        }
        Ok(Self {
            msg_id: MessageId(f.fixed(0)?),
            mailbox: MailboxId(f.fixed(1)?),
            which: Which::from_code(f.uint(2)?).ok_or(FormatError::Invalid {
                key: 2,
                why: "which must be 2 or 3",
            })?,
            enc: f.bytes(3)?.to_vec(),
            ct: f.bytes(4)?.to_vec(),
            release,
        })
    }
}
