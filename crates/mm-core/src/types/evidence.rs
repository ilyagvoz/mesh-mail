//! The evidence file (`.mmevidence`, design §11.7): everything a third party
//! needs to check one message's evidence chain.

use std::fmt;

use crate::cbor::{self, MapBuilder, Value};
use crate::ids::{MailboxId, Oid};
use crate::object::{Fields, FormatError, ObjectType, SignedObject, as_array, as_bytes};
use crate::params::Limits;

/// The evidence file's format version.
pub const EVIDENCE_VERSION: u64 = 1;

/// A disclosed wrap secret: `{0: mailbox, 1: rs, 2: KeyBundle oid}`.
/// `rs` opens only this recipient's wrap of this one message.
#[derive(Clone, PartialEq, Eq)]
pub struct DisclosedWrap {
    pub mailbox: MailboxId,
    pub rs: [u8; 32],
    /// The recipient KeyBundle the wrap was sealed to.
    pub key_bundle: Oid,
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

/// A disclosed capsule key (v1.2 key 8): the single-shot HPKE context's AEAD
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

impl fmt::Debug for DisclosedCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DisclosedCapsule")
            .field("digest", &crate::ids::base32(&self.digest))
            .field("capsule_len", &self.capsule.len())
            .finish()
    }
}

/// One message's evidence file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBundle {
    /// Every statement of the chain: Submit, SubmissionReceipt, custody,
    /// accept, delivery, release, read receipts, stamps and bounces.
    pub statements: Vec<SignedObject>,
    /// UserCerts, DeviceCerts, KeyBundles, NodeCerts with endorsements,
    /// OperatorCerts, the Charter chain and NodeKeys.
    pub certificates: Vec<SignedObject>,
    pub revocations: Vec<SignedObject>,
    pub envelope: SignedObject,
    pub sealed_body: Vec<u8>,
    /// The content key, which opens this one message.
    pub cek: Option<[u8; 32]>,
    pub wraps: Vec<DisclosedWrap>,
    pub capsules: Vec<DisclosedCapsule>,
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

impl EvidenceBundle {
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
        let mut b = MapBuilder::new();
        b.put(0, EVIDENCE_VERSION)
            .put(1, objects_value(&self.statements))
            .put(2, objects_value(&self.certificates))
            .put(3, objects_value(&self.revocations))
            .put(4, self.envelope.to_bytes())
            .put(5, self.sealed_body.clone())
            .put_opt(6, self.cek)
            .put_opt(7, wraps)
            .put_opt(8, capsules);
        cbor::encode(&Value::Map(b.build()))
    }

    /// Parses an evidence file of at most `limit` bytes.
    pub fn decode(bytes: &[u8], limit: usize, limits: &Limits) -> Result<Self, FormatError> {
        let v = cbor::decode(bytes, limit)?;
        let f = Fields::nested(&v, None, &[0, 1, 2, 3, 4, 5, 6, 7, 8], limits)?;
        let version = f.uint(0)?;
        if version != EVIDENCE_VERSION {
            return Err(FormatError::BadVersion(version));
        }
        let envelope = f.signed(4)?;
        if envelope.t() != ObjectType::Envelope {
            return Err(FormatError::Invalid {
                key: 4,
                why: "not an Envelope",
            });
        }
        let mut wraps = Vec::new();
        for w in f.opt_array(7)?.unwrap_or_default() {
            let m = Fields::nested(w, Some(7), &[0, 1, 2], limits)?;
            wraps.push(DisclosedWrap {
                mailbox: MailboxId(m.fixed(0)?),
                rs: m.fixed(1)?,
                key_bundle: Oid(m.fixed(2)?),
            });
        }
        let mut capsules = Vec::new();
        for c in f.opt_array(8)?.unwrap_or_default() {
            let m = Fields::nested(c, Some(8), &[0, 1, 2, 3], limits)?;
            capsules.push(DisclosedCapsule {
                digest: m.fixed(0)?,
                capsule: m.bytes(1)?.to_vec(),
                key: m.fixed(2)?,
                nonce: m.fixed(3)?,
            });
        }
        Ok(Self {
            statements: objects_from(f.value(1)?, 1, limits)?,
            certificates: objects_from(f.value(2)?, 2, limits)?,
            revocations: objects_from(f.value(3)?, 3, limits)?,
            envelope,
            sealed_body: f.bytes(5)?.to_vec(),
            cek: f.opt_fixed(6)?,
            wraps,
            capsules,
        })
    }
}
