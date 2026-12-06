//! Read receipts and read-receipt capsules (design v1.4 §11.5).

use mm_core::MessageId;
use mm_core::ids::{MailboxId, MeshId, Oid, sha256};
use mm_core::object::{ObjectType, SignedObject};
use mm_core::params::Limits;
use mm_core::types::{ReadReceipt, ReadStatus, RejectCode, Sealed};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::CryptoError;
use crate::hpke::{self, N_ENC, aead_open};
use crate::info;
use crate::kem::{KemPublic, KemSecret};
use crate::pad;
use crate::rng::SecureRng;
use crate::suite;

/// A status-3 rejection (§11.5). Codes 1–3 come before any DeliveryReceipt:
/// no `delivery` and no `releases`. Codes 4–10 name the device's
/// DeliveryReceipt and embed the ReleaseReceipts that came with the grants
/// the device received for this message (key 22): for codes 5–10 at least
/// the which-2 one, since the device cannot reach those checks without it.
pub fn rejection(
    msg_id: MessageId,
    accept: Oid,
    delivery: Option<Oid>,
    message: Option<Oid>,
    code: RejectCode,
    releases: Vec<SignedObject>,
) -> Result<ReadReceipt, CryptoError> {
    if code.before_delivery() != delivery.is_none() {
        return Err(CryptoError::Invalid(
            "codes 1-3 have no DeliveryReceipt, codes 4-10 have one",
        ));
    }
    if code.before_delivery() && !releases.is_empty() {
        return Err(CryptoError::Invalid(
            "a rejection before delivery embeds no ReleaseReceipt",
        ));
    }
    Ok(ReadReceipt {
        msg_id,
        message,
        delivery,
        status: ReadStatus::Rejected,
        reason: Some(code as u64),
        accept: Some(accept),
        releases: (!code.before_delivery()).then_some(releases),
    })
}

/// A status-1 receipt: the message was displayed.
pub fn displayed(msg_id: MessageId, message: Oid, delivery: Oid) -> ReadReceipt {
    ReadReceipt {
        msg_id,
        message: Some(message),
        delivery: Some(delivery),
        status: ReadStatus::Displayed,
        reason: None,
        accept: None,
        releases: None,
    }
}

/// A status-2 receipt: the device opens a certified message.
pub fn certified_open(msg_id: MessageId, delivery: Oid) -> ReadReceipt {
    ReadReceipt {
        msg_id,
        message: None,
        delivery: Some(delivery),
        status: ReadStatus::CertifiedOpen,
        reason: None,
        accept: None,
        releases: None,
    }
}

/// A status-4 receipt: the device declines a certified message.
pub fn declined(msg_id: MessageId, delivery: Oid) -> ReadReceipt {
    ReadReceipt {
        status: ReadStatus::Declined,
        ..certified_open(msg_id, delivery)
    }
}

/// The key and nonce that open exactly one capsule: the key and base nonce
/// of its single-shot HPKE context (§11.5, evidence key 8). Equality is
/// constant-time (§4.1).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CapsuleKey {
    pub key: [u8; 32],
    pub nonce: [u8; 12],
}

impl PartialEq for CapsuleKey {
    fn eq(&self, other: &Self) -> bool {
        (self.key.ct_eq(&other.key) & self.nonce.ct_eq(&other.nonce)).into()
    }
}

impl Eq for CapsuleKey {}

impl std::fmt::Debug for CapsuleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CapsuleKey(..)")
    }
}

/// `SHA-256(capsule)`, the Stamp's digest of a capsule; also the digest of
/// a status-3 receipt sent in clear (of its SignedObject bytes).
pub fn digest(bytes: &[u8]) -> [u8; 32] {
    sha256(&[bytes])
}

/// Seals a status-1 receipt to the sender's current MEK, of either suite.
/// The capsule bytes are `enc ‖ ct`, `enc` of the MEK suite's `Nenc`.
pub fn seal_capsule(
    rng: &mut impl SecureRng,
    sender_mek: &impl KemPublic,
    mesh: &MeshId,
    sender_mailbox: &MailboxId,
    msg_id: &MessageId,
    receipt: &SignedObject,
) -> Result<Vec<u8>, CryptoError> {
    if receipt.t() != ObjectType::ReadReceipt {
        return Err(CryptoError::Invalid("a capsule holds a ReadReceipt"));
    }
    let padded = pad::pad512(&receipt.to_bytes());
    let sealed = sender_mek.seal(rng, &info::rcpt(mesh, sender_mailbox, msg_id), b"", &padded)?;
    Ok([sealed.enc, sealed.ct].concat())
}

/// Splits a capsule at `n_enc`, the `Nenc` of its MEK's suite.
fn split_at(capsule: &[u8], n_enc: usize) -> Result<Sealed, CryptoError> {
    if capsule.len() < n_enc + hpke::N_TAG + pad::CAPSULE_BLOCK {
        return Err(CryptoError::DecryptFailed);
    }
    let (enc, ct) = capsule.split_at(n_enc);
    Ok(Sealed {
        enc: enc.to_vec(),
        ct: ct.to_vec(),
    })
}

/// Whether a capsule has the shape of one sealed with an `enc` of `n_enc`
/// bytes: `enc`, then a whole number of 512-byte blocks and the tag.
fn has_shape(capsule: &[u8], n_enc: usize) -> bool {
    capsule
        .len()
        .checked_sub(n_enc + hpke::N_TAG + pad::CAPSULE_BLOCK)
        .is_some_and(|rest| rest % pad::CAPSULE_BLOCK == 0)
}

/// The `Nenc` of a capsule whose MEK suite the reader does not know (a
/// verifier with a disclosed key and nonce, §11.7): suite 2's when the
/// capsule has suite 2's shape, else suite 1's, as before. The two shapes
/// never meet: `Nenc` differs by 1088 bytes, which is not a multiple of
/// 512. Opening needs no KEM, so a build without suite 2 reads a suite-2
/// capsule too.
fn n_enc_of(capsule: &[u8]) -> usize {
    match suite::enc_len_of(2) {
        Some(n) if has_shape(capsule, n) => n,
        _ => N_ENC,
    }
}

fn decode_inner(padded: &[u8], limits: &Limits) -> Result<SignedObject, CryptoError> {
    let inner = pad::unpad512(padded)?;
    let obj = SignedObject::decode(inner, limits)?;
    if obj.t() != ObjectType::ReadReceipt {
        return Err(CryptoError::Invalid("a capsule holds a ReadReceipt"));
    }
    Ok(obj)
}

/// Opens a capsule with the sender's MEK, of either suite, returning the
/// receipt and the key and nonce to keep for evidence. The capsule is split
/// at the `Nenc` of the MEK's suite (§11.5).
pub fn open_capsule(
    mek: &impl KemSecret,
    mesh: &MeshId,
    sender_mailbox: &MailboxId,
    msg_id: &MessageId,
    capsule: &[u8],
    limits: &Limits,
) -> Result<(SignedObject, CapsuleKey), CryptoError> {
    let sealed = split_at(capsule, mek.suite().enc_len())?;
    let mut ctx = mek.setup_receiver(&sealed.enc, &info::rcpt(mesh, sender_mailbox, msg_id))?;
    let key = CapsuleKey {
        key: *ctx.key(),
        nonce: *ctx.base_nonce(),
    };
    let padded = ctx.open(b"", &sealed.ct)?;
    Ok((decode_inner(&padded, limits)?, key))
}

/// Opens a capsule with a disclosed key and nonce (the verifier, §11.7),
/// of either suite: the capsule's length tells its `Nenc`.
pub fn open_capsule_with_key(
    key: &CapsuleKey,
    capsule: &[u8],
    limits: &Limits,
) -> Result<SignedObject, CryptoError> {
    let sealed = split_at(capsule, n_enc_of(capsule))?;
    let padded = aead_open(&key.key, &key.nonce, b"", &sealed.ct)?;
    decode_inner(&padded, limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::KemSecretKey;
    use crate::rng::SeededRng;

    #[test]
    fn rejection_pairing() {
        let limits = Limits::default();
        let (mid, a, d) = (MessageId([1; 32]), Oid([2; 32]), Oid([3; 32]));
        let ok = |r: Result<ReadReceipt, CryptoError>| r.unwrap().well_formed(&limits).is_ok();
        assert!(ok(rejection(
            mid,
            a,
            None,
            None,
            RejectCode::K1DoesNotOpen,
            vec![]
        )));
        assert!(rejection(mid, a, Some(d), None, RejectCode::K1DoesNotOpen, vec![]).is_err());
        // Before delivery nothing is embedded.
        let release = SignedObject::from_parts(ObjectType::ReleaseReceipt, vec![0xa0], [0; 64]);
        assert!(rejection(mid, a, None, None, RejectCode::MekNotHeld, vec![release]).is_err());
        // A code 4 may embed nothing (its release did not verify).
        assert!(ok(rejection(
            mid,
            a,
            Some(d),
            None,
            RejectCode::GrantMismatch,
            vec![]
        )));
        // A code 5 without its which-2 release is malformed.
        let r = rejection(mid, a, Some(d), None, RejectCode::KwDoesNotOpen, vec![]).unwrap();
        assert!(r.well_formed(&limits).is_err());
        assert!(rejection(mid, a, None, None, RejectCode::KwDoesNotOpen, vec![]).is_err());
        assert!(displayed(mid, a, d).well_formed(&limits).is_ok());
        assert!(certified_open(mid, d).well_formed(&limits).is_ok());
        assert!(declined(mid, d).well_formed(&limits).is_ok());
    }

    #[test]
    fn capsule_keys_compare_in_constant_time() {
        // The comparison covers both the key and the nonce.
        let a = CapsuleKey {
            key: [1; 32],
            nonce: [2; 12],
        };
        assert_eq!(a, a.clone());
        let mut b = a.clone();
        b.nonce[11] ^= 1;
        assert_ne!(a, b);
        let mut b = a.clone();
        b.key[0] ^= 1;
        assert_ne!(a, b);
    }

    #[test]
    fn capsule_round_trip() {
        let mut rng = SeededRng::from_u64(8);
        let limits = Limits::default();
        let mek = KemSecretKey::generate(&mut rng);
        let (mesh, mb, mid) = (MeshId([1; 32]), MailboxId([2; 16]), MessageId([3; 32]));
        let receipt = SignedObject::from_parts(ObjectType::ReadReceipt, vec![0xa0; 280], [5; 64]);
        let capsule =
            seal_capsule(&mut rng, &mek.public_key(), &mesh, &mb, &mid, &receipt).unwrap();
        assert_eq!(capsule.len(), 32 + 512 + 16);
        let (got, key) = open_capsule(&mek, &mesh, &mb, &mid, &capsule, &limits).unwrap();
        assert_eq!(got, receipt);
        assert_eq!(
            open_capsule_with_key(&key, &capsule, &limits).unwrap(),
            receipt
        );
        // The key opens only this capsule.
        let other = seal_capsule(&mut rng, &mek.public_key(), &mesh, &mb, &mid, &receipt).unwrap();
        assert!(open_capsule_with_key(&key, &other, &limits).is_err());
        assert!(open_capsule(&mek, &mesh, &mb, &MessageId([4; 32]), &capsule, &limits).is_err());
    }
}
