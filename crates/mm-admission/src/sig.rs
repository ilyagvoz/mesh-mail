//! Ed25519 under strict rules (design §4.1).
//!
//! Public keys are accepted only in canonical encoding, never small-order
//! and never with a torsion component. Signatures are checked with
//! `verify_strict`, which refuses a non-canonical `S` and a small-order or
//! non-canonical `R`. Every node uses the same rule, so all nodes agree on
//! which statements are valid. (This mirrors the crypto core's `sig` module
//! and is replaced by it once that has merged.)

use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer as _, SigningKey as DalekKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ids::{self, KeyAlg, Kid};
use crate::rng::Rng;

/// A validated Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicKey {
    key: VerifyingKey,
    bytes: [u8; 32],
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.kid())
    }
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        // The same key is parsed several times as a statement goes through
        // intake (its body's check, its signer's lookup, the index), and
        // each parse costs two point decompressions and a scalar
        // multiplication. A small per-thread table of keys that passed,
        // one slot per first byte, answers a repeat; a key is taken from
        // it only when all 32 bytes match, so the answer is the same. A key
        // that fails is never stored, and one that evicts another costs
        // only the next parse of that one.
        thread_local! {
            static PASSED: std::cell::RefCell<Vec<Option<PublicKey>>> =
                std::cell::RefCell::new(vec![None; 256]);
        }
        let slot = usize::from(bytes[0]);
        if let Some(pk) = PASSED.with(|t| t.borrow()[slot].filter(|k| k.bytes == *bytes)) {
            return Ok(pk);
        }
        let pk = Self::parse(bytes)?;
        PASSED.with(|t| t.borrow_mut()[slot] = Some(pk));
        Ok(pk)
    }

    fn parse(bytes: &[u8; 32]) -> Result<Self> {
        // Canonical, not the identity, no torsion: rules out every
        // small-order point too.
        CompressedEdwardsY(*bytes)
            .decompress_nist_full()
            .ok_or(Error::BadPublicKey)?;
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::BadPublicKey)?;
        if key.is_weak() {
            return Err(Error::BadPublicKey);
        }
        Ok(Self { key, bytes: *bytes })
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    pub fn kid(&self) -> Kid {
        ids::kid(KeyAlg::Ed25519, &self.bytes)
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<()> {
        // One signature is often checked more than once under one key: a
        // signer checks the signature it just made, intake checks it
        // again, and a NodeCert's proof of possession is checked each time
        // the NodeCert is parsed. A small per-thread table of checks that
        // passed, one slot per first byte of the signature (its `R`, as
        // good as random), answers a repeat. It answers only when key,
        // signature and message all match byte for byte, so the answer is
        // the one `verify_strict` gave; a check that fails is never stored,
        // nor one of a message over `VERIFIED_MSG_MAX` bytes.
        const SLOTS: usize = 64;
        const VERIFIED_MSG_MAX: usize = 2048;
        thread_local! {
            static VERIFIED: std::cell::RefCell<Vec<Option<Verified>>> =
                std::cell::RefCell::new(vec![None; SLOTS]);
        }
        let slot = usize::from(sig[0]) % SLOTS;
        let seen = VERIFIED.with(|t| {
            t.borrow()[slot]
                .as_ref()
                .is_some_and(|v| v.key == self.bytes && v.sig == *sig && v.msg == msg)
        });
        if seen {
            return Ok(());
        }
        self.key
            .verify_strict(msg, &Signature::from_bytes(sig))
            .map_err(|_| Error::BadSignature)?;
        if msg.len() <= VERIFIED_MSG_MAX {
            VERIFIED.with(|t| {
                t.borrow_mut()[slot] = Some(Verified {
                    key: self.bytes,
                    sig: *sig,
                    msg: msg.to_vec(),
                })
            });
        }
        Ok(())
    }
}

/// A signature check that passed ([`PublicKey::verify`]).
#[derive(Clone)]
struct Verified {
    key: [u8; 32],
    sig: [u8; 64],
    msg: Vec<u8>,
}

/// Anything that signs for one Ed25519 key: a node key, an operator key, or
/// the stewards' threshold root (whose output is an ordinary Ed25519
/// signature). Keeping signing behind this lets a hardware key or a FROST
/// ceremony stand in (design §5.2).
pub trait Signer {
    fn public_key(&self) -> PublicKey;

    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64];

    /// Signs, or says why it could not. Statements are signed through this
    /// ([`crate::object::sign`]), so a signer that can fail, like the
    /// stewards' FROST root, reports the failure instead of a signature
    /// that verifies under nothing.
    fn try_sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
        Ok(self.sign_bytes(msg))
    }

    fn kid(&self) -> Kid {
        self.public_key().kid()
    }
}

/// An Ed25519 private key in memory. Wiped on drop; never printed.
pub struct SigningKey {
    key: DalekKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.kid())
    }
}

impl SigningKey {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.as_mut());
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: DalekKey::from_bytes(seed),
        }
    }

    pub fn to_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }
}

impl Signer for SigningKey {
    fn public_key(&self) -> PublicKey {
        // [s]B is always a valid prime-order point (the test below checks
        // it against `from_bytes`), so this skips the checks of
        // `PublicKey::from_bytes`: two decompressions and a scalar
        // multiplication on every `kid()` of a key we hold.
        let key = self.key.verifying_key();
        PublicKey {
            bytes: key.to_bytes(),
            key,
        }
    }

    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    #[test]
    fn sign_and_verify_strictly() {
        let k = SigningKey::generate(&mut SeededRng::new(1));
        let sig = k.sign_bytes(b"m");
        k.public_key().verify(b"m", &sig).unwrap();
        assert_eq!(k.public_key().verify(b"n", &sig), Err(Error::BadSignature));
    }

    #[test]
    fn a_held_keys_public_key_passes_every_check_of_from_bytes() {
        let mut rng = SeededRng::new(3);
        for _ in 0..64 {
            let k = SigningKey::generate(&mut rng);
            let pk = k.public_key();
            assert_eq!(PublicKey::from_bytes(&pk.to_bytes()), Ok(pk));
        }
    }

    #[test]
    fn refuses_small_order_and_non_canonical_keys() {
        // The identity point.
        let mut id = [0u8; 32];
        id[0] = 1;
        assert_eq!(PublicKey::from_bytes(&id), Err(Error::BadPublicKey));
        // A small-order point (order 4): y = 0.
        assert_eq!(PublicKey::from_bytes(&[0u8; 32]), Err(Error::BadPublicKey));
        // Non-canonical y >= p.
        let mut nc = [0xff; 32];
        nc[31] = 0x7f;
        assert_eq!(PublicKey::from_bytes(&nc), Err(Error::BadPublicKey));
    }

    #[test]
    fn refuses_non_canonical_s() {
        let k = SigningKey::generate(&mut SeededRng::new(2));
        let mut sig = k.sign_bytes(b"m");
        // S + L is non-canonical; verify_strict must refuse it.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let mut carry = 0u16;
        for i in 0..32 {
            let s = u16::from(sig[32 + i]) + u16::from(L[i]) + carry;
            sig[32 + i] = s as u8;
            carry = s >> 8;
        }
        assert!(k.public_key().verify(b"m", &sig).is_err());
    }
}
