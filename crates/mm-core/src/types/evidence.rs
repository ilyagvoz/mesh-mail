//! The evidence file (`.mmevidence`, design v1.4 §11.7): everything a third
//! party needs to check one message's evidence chain.

use std::fmt;

use zeroize::Zeroize;

use crate::cbor::{self, MapBuilder, Value};
use crate::ids::{Eid, MailboxId, Oid};
use crate::object::{
    Fields, FormatError, ObjectType, SignedObject, as_array, as_bytes, fixed_list_value,
};
use crate::params::Limits;

/// The evidence file's format version (2 from design v1.3).
pub const EVIDENCE_VERSION: u64 = 2;

/// A disclosed wrap secret: `{0: mailbox, 1: rs, 2: KeyBundle oid}`.
/// `rs` opens only this recipient's wrap of this one message.
#[derive(Clone, PartialEq, Eq)]
pub struct DisclosedWrap {
    pub mailbox: MailboxId,
    pub rs: [u8; 32],
    /// The recipient KeyBundle the wrap was sealed to: the one whose key id
    /// is the entry's `mek`.
    pub key_bundle: Oid,
}

impl Drop for DisclosedWrap {
    fn drop(&mut self) {
        self.rs.zeroize();
    }
}

impl fmt::Debug for DisclosedWrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisclosedWrap")
            .field("mailbox", &self.mailbox)
            .field("rs", &"[disclosed]")
            .field("key_bundle", &self.key_bundle)
            .finish()
    }
}

/// A disclosed capsule key (key 8): the single-shot HPKE context's AEAD
/// key and base nonce, which open only this one read-receipt capsule.
#[derive(Clone, PartialEq, Eq)]
pub struct DisclosedCapsule {
    /// `SHA-256(capsule)`, as the Stamp's digest.
    pub digest: [u8; 32],
    /// The capsule bytes, `enc ‖ ct`.
    pub capsule: Vec<u8>,
    pub key: [u8; 32],
    pub nonce: [u8; 12],
}

impl Drop for DisclosedCapsule {
    fn drop(&mut self) {
        self.key.zeroize();
        self.nonce.zeroize();
    }
}

impl fmt::Debug for DisclosedCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisclosedCapsule")
            .field("digest", &crate::ids::base32(&self.digest))
            .field("capsule_len", &self.capsule.len())
            .finish()
    }
}

/// The committed wrap hashes of one Envelope's sealed list (key 10):
/// `{0: eid, 1: wrap_hashes}`, sorted ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedWraps {
    pub eid: Eid,
    pub wrap_hashes: Vec<[u8; 32]>,
}

/// One message's evidence file. Its `Debug` output names the content key
/// and the disclosed secrets only by their presence.
#[derive(Clone, PartialEq, Eq)]
pub struct EvidenceBundle {
    /// Every statement of the chain: Submit, SubmissionReceipt, custody,
    /// accept, delivery, release, read receipts, stamps and bounces.
    pub statements: Vec<SignedObject>,
    /// UserCerts, DeviceCerts, KeyBundles, NodeCerts with endorsements,
    /// OperatorCerts, the Charter chain and NodeKeys.
    pub certificates: Vec<SignedObject>,
    pub revocations: Vec<SignedObject>,
    /// Key 4: Envelope bodies, as the sender's device rebuilt them (the
    /// CBOR body bytes the origin signed). An Envelope SignedObject is
    /// accepted too, and its body used ([`EvidenceBundle::envelope_bodies`]).
    pub envelopes: Vec<Vec<u8>>,
    pub sealed_body: Vec<u8>,
    /// The content key, which opens this one message.
    pub cek: Option<[u8; 32]>,
    pub wraps: Vec<DisclosedWrap>,
    pub capsules: Vec<DisclosedCapsule>,
    /// Key 9: every list hash `lh_j` of the Submission, in order.
    pub list_hashes: Option<Vec<[u8; 32]>>,
    /// Key 10: the committed wrap hashes per Envelope.
    pub committed: Vec<CommittedWraps>,
}

impl Drop for EvidenceBundle {
    fn drop(&mut self) {
        if let Some(cek) = self.cek.as_mut() {
            cek.zeroize();
        }
    }
}

impl fmt::Debug for EvidenceBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvidenceBundle")
            .field("statements", &self.statements)
            .field("certificates", &self.certificates)
            .field("revocations", &self.revocations)
            .field("envelopes", &self.envelopes.len())
            .field("sealed_body_len", &self.sealed_body.len())
            .field("cek", &self.cek.as_ref().map(|_| "[disclosed]"))
            .field("wraps", &self.wraps)
            .field("capsules", &self.capsules)
            .field("list_hashes", &self.list_hashes)
            .field("committed", &self.committed)
            .finish()
    }
}

fn objects_value(objs: &[SignedObject]) -> Value {
    Value::Array(objs.iter().map(|o| Value::Bytes(o.to_bytes())).collect())
}

fn objects_from(v: &Value, key: u64, limits: &Limits) -> Result<Vec<SignedObject>, FormatError> {
    as_array(v, key)?
        .iter()
        .map(|o| SignedObject::decode(as_bytes(o, key)?, limits))
        .collect()
}

/// The body bytes of one key-4 entry: an Envelope SignedObject (a CBOR
/// array) gives its body; anything else is taken as a body.
fn envelope_body(bytes: &[u8], limits: &Limits) -> Result<Vec<u8>, FormatError> {
    // A SignedObject is a CBOR array (major type 4); a body is a map.
    if bytes.first().is_some_and(|b| b >> 5 == 4) {
        let obj = SignedObject::decode(bytes, limits)?;
        if obj.t() != ObjectType::Envelope {
            return Err(FormatError::Invalid {
                key: 4,
                why: "key 4 holds Envelopes only",
            });
        }
        return Ok(obj.body().to_vec());
    }
    Ok(bytes.to_vec())
}

impl EvidenceBundle {
    /// The Envelope bodies of key 4, each SignedObject replaced by its body.
    pub fn envelope_bodies(&self, limits: &Limits) -> Result<Vec<Vec<u8>>, FormatError> {
        self.envelopes
            .iter()
            .map(|e| envelope_body(e, limits))
            .collect()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let wraps = (!self.wraps.is_empty()).then(|| {
            Value::Array(
                self.wraps
                    .iter()
                    .map(|w| {
                        let mut b = MapBuilder::new();
                        b.put(0, w.mailbox.0).put(1, w.rs).put(2, w.key_bundle.0);
                        Value::Map(b.build())
                    })
                    .collect(),
            )
        });
        let capsules = (!self.capsules.is_empty()).then(|| {
            Value::Array(
                self.capsules
                    .iter()
                    .map(|c| {
                        let mut b = MapBuilder::new();
                        b.put(0, c.digest)
                            .put(1, c.capsule.clone())
                            .put(2, c.key)
                            .put(3, c.nonce);
                        Value::Map(b.build())
                    })
                    .collect(),
            )
        });
        let committed = (!self.committed.is_empty()).then(|| {
            Value::Array(
                self.committed
                    .iter()
                    .map(|c| {
                        let mut b = MapBuilder::new();
                        b.put(0, c.eid.0).put(1, fixed_list_value(&c.wrap_hashes));
                        Value::Map(b.build())
                    })
                    .collect(),
            )
        });
        let mut b = MapBuilder::new();
        b.put(0, EVIDENCE_VERSION)
            .put(1, objects_value(&self.statements))
            .put(2, objects_value(&self.certificates))
            .put(3, objects_value(&self.revocations))
            .put(
                4,
                Value::Array(
                    self.envelopes
                        .iter()
                        .map(|e| Value::Bytes(e.clone()))
                        .collect(),
                ),
            )
            .put(5, self.sealed_body.clone())
            .put_opt(6, self.cek)
            .put_opt(7, wraps)
            .put_opt(8, capsules)
            .put_opt(9, self.list_hashes.as_deref().map(fixed_list_value))
            .put_opt(10, committed);
        // The tree and the encoding hold the content key and the disclosed
        // secrets: encode into one buffer of exact size (no reallocation
        // leaves a copy behind), then wipe the tree.
        let mut value = Value::Map(b.build());
        let bytes = cbor::encode_exact(&value);
        value.wipe();
        bytes
    }

    /// Parses an evidence file of at most `limit` bytes.
    pub fn decode(bytes: &[u8], limit: usize, limits: &Limits) -> Result<Self, FormatError> {
        let mut v = cbor::decode(bytes, limit)?;
        let parsed = Self::from_tree(&v, limits);
        // The decoded tree held the content key and the disclosed secrets.
        v.wipe();
        parsed
    }

    fn from_tree(v: &Value, limits: &Limits) -> Result<Self, FormatError> {
        let f = Fields::nested(v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10], limits)?;
        let version = f.uint(0)?;
        if version != EVIDENCE_VERSION {
            return Err(FormatError::BadVersion(version));
        }
        let mut envelopes = Vec::new();
        for e in f.array(4)? {
            let b = as_bytes(e, 4)?;
            if b.len() > limits.max_envelope_bytes {
                return Err(FormatError::Invalid {
                    key: 4,
                    why: "an Envelope longer than max_envelope_bytes",
                });
            }
            envelope_body(b, limits)?;
            envelopes.push(b.to_vec());
        }
        // Sized once, so that no reallocation moves a secret and leaves the
        // old copy behind.
        let raw_wraps = f.opt_array(7)?.unwrap_or_default();
        let mut wraps = Vec::with_capacity(raw_wraps.len());
        for w in raw_wraps {
            let m = Fields::nested(w, Some(7), &[0, 1, 2], limits)?;
            wraps.push(DisclosedWrap {
                mailbox: MailboxId(m.fixed(0)?),
                rs: m.fixed(1)?,
                key_bundle: Oid(m.fixed(2)?),
            });
        }
        let raw_capsules = f.opt_array(8)?.unwrap_or_default();
        let mut capsules = Vec::with_capacity(raw_capsules.len());
        for c in raw_capsules {
            let m = Fields::nested(c, Some(8), &[0, 1, 2, 3], limits)?;
            capsules.push(DisclosedCapsule {
                digest: m.fixed(0)?,
                capsule: m.bytes(1)?.to_vec(),
                key: m.fixed(2)?,
                nonce: m.fixed(3)?,
            });
        }
        let list_hashes = match f.opt_value(9) {
            None => None,
            Some(_) => Some(f.fixed_list::<32>(9, limits.max_submit_refs)?),
        };
        let mut committed = Vec::new();
        for c in f.opt_array(10)?.unwrap_or_default() {
            let m = Fields::nested(c, Some(10), &[0, 1], limits)?;
            committed.push(CommittedWraps {
                eid: Oid(m.fixed(0)?),
                wrap_hashes: m.fixed_list(1, limits.max_rcpts_sealed / 32)?,
            });
        }
        Ok(Self {
            statements: objects_from(f.value(1)?, 1, limits)?,
            certificates: objects_from(f.value(2)?, 2, limits)?,
            revocations: objects_from(f.value(3)?, 3, limits)?,
            envelopes,
            sealed_body: f.bytes(5)?.to_vec(),
            cek: f.opt_fixed(6)?,
            wraps,
            capsules,
            list_hashes,
            committed,
        })
    }
}
