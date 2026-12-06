//! Ed25519 signatures on statements (design §3.3, §4.1).
//!
//! Public keys are accepted only in canonical encoding, never the identity
//! or another small-order point, and only in the prime-order subgroup.
//! Signatures are checked with `verify_strict`, which also refuses a
//! non-canonical `S` and a small-order or non-canonical `R`. Every node uses
//! the same rule, so all nodes agree on which statements are valid.

use std::fmt;

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer as _, SigningKey as DalekSigningKey, VerifyingKey};
use mm_core::ids::{self, KeyAlg, Kid, MeshId};
use mm_core::object::{Body, Header, SignedObject, Statement};
use mm_core::params::Limits;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::rng::SecureRng;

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
    /// Parses and validates a public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        // Canonical encoding, not the identity, no torsion component: this
        // also rules out every small-order point.
        CompressedEdwardsY(*bytes)
            .decompress_nist_full()
            .ok_or(CryptoError::BadPublicKey)?;
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::BadPublicKey)?;
        if key.is_weak() {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(Self { key, bytes: *bytes })
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The key id (`alg` = Ed25519).
    pub fn kid(&self) -> Kid {
        ids::kid(KeyAlg::Ed25519, &self.bytes)
    }

    /// Strict verification of a signature over `msg`.
    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
        let sig = Signature::from_bytes(sig);
        self.key
            .verify_strict(msg, &sig)
            .map_err(|_| CryptoError::BadSignature)
    }
}

/// Anything that signs for one Ed25519 key. Node keys, operator keys and the
/// FROST mesh root (whose output is an ordinary Ed25519 signature) all sign
/// through this, so a hardware key or a threshold ceremony can stand in for
/// [`SigningKey`] later (design §5.2).
pub trait Signer {
    fn public_key(&self) -> PublicKey;

    /// An Ed25519 signature over `msg`.
    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64];

    fn kid(&self) -> Kid {
        self.public_key().kid()
    }
}

/// An Ed25519 private key held in memory. Wiped on drop; never printed.
pub struct SigningKey {
    key: DalekSigningKey,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey({})", self.kid())
    }
}

impl SigningKey {
    /// A new key from 32 random bytes.
    pub fn generate(rng: &mut impl SecureRng) -> Self {
        let seed = Zeroizing::new(rng.bytes::<32>());
        Self::from_seed(&seed)
    }

    /// The key whose RFC 8032 secret seed is `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: DalekSigningKey::from_bytes(seed),
        }
    }

    /// The secret seed, for storage in the OS keychain or a backup.
    pub fn to_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }
}

impl Signer for SigningKey {
    fn public_key(&self) -> PublicKey {
        let bytes = self.key.verifying_key().to_bytes();
        match PublicKey::from_bytes(&bytes) {
            Ok(pk) => pk,
            // [s]B for the prime-order base point B is always valid.
            Err(_) => unreachable!("an Ed25519 key's own public key is valid"),
        }
    }

    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }
}

/// Signs a statement. Its header must name the signer's key id.
pub fn sign<B: Body>(
    signer: &dyn Signer,
    statement: &Statement<B>,
) -> Result<SignedObject, CryptoError> {
    if statement.header.signer != signer.kid() {
        return Err(CryptoError::WrongSigner);
    }
    let body = statement.encode()?;
    let sig = signer.sign_bytes(&mm_core::object::signature_input(B::TYPE, &body));
    Ok(SignedObject::from_parts(B::TYPE, body, sig))
}

/// A statement whose signature has been checked. Only the verification
/// functions of this crate make one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified<B> {
    object: SignedObject,
    statement: Statement<B>,
}

impl<B> Verified<B> {
    pub fn object(&self) -> &SignedObject {
        &self.object
    }

    pub fn header(&self) -> &Header {
        &self.statement.header
    }

    pub fn body(&self) -> &B {
        &self.statement.body
    }

    pub fn statement(&self) -> &Statement<B> {
        &self.statement
    }

    /// The statement's object id.
    pub fn oid(&self) -> mm_core::Oid {
        self.object.oid()
    }
}

/// Checks a signed object in the order of design §3.3: type, body, mesh,
/// signer, then the strict signature.
pub fn verify<B: Body>(
    object: &SignedObject,
    key: &PublicKey,
    mesh: &MeshId,
    limits: &Limits,
) -> Result<Verified<B>, CryptoError> {
    let statement = object.parse::<B>(limits)?;
    if statement.header.mesh != *mesh {
        return Err(CryptoError::WrongMesh);
    }
    if statement.header.signer != key.kid() {
        return Err(CryptoError::WrongSigner);
    }
    key.verify(&object.signature_input(), object.sig())?;
    Ok(Verified {
        object: object.clone(),
        statement,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// RFC 8032 §7.1 TEST 1, 2 and 3 (also the first lines of the SUPERCOP
    /// `sign.input` vectors).
    #[test]
    fn rfc8032_vectors() {
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (sk, pk, msg, sig) in cases {
            let key = SigningKey::from_seed(&h(sk).try_into().unwrap());
            assert_eq!(hex::encode(key.public_key().to_bytes()), pk);
            let s = key.sign_bytes(&h(msg));
            assert_eq!(hex::encode(s), sig);
            let pk = PublicKey::from_bytes(&h(pk).try_into().unwrap()).unwrap();
            pk.verify(&h(msg), &s).unwrap();
            assert_eq!(pk.verify(b"other", &s), Err(CryptoError::BadSignature));
        }
    }

    #[test]
    fn small_order_and_non_canonical_keys_are_refused() {
        // The identity, a small-order point of order 2 and 4, and a
        // non-canonical encoding of the identity (y = p + 1).
        for bad in [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            let bytes: [u8; 32] = h(bad).try_into().unwrap();
            assert_eq!(
                PublicKey::from_bytes(&bytes),
                Err(CryptoError::BadPublicKey),
                "{bad}"
            );
        }
        // A valid key plus a small-order component (mixed order) is refused.
        let key = SigningKey::from_seed(&[7; 32]).public_key();
        let a = CompressedEdwardsY(key.to_bytes()).decompress().unwrap();
        let t = CompressedEdwardsY(
            h("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
                .try_into()
                .unwrap(),
        )
        .decompress()
        .unwrap();
        let mixed = (a + t).compress().to_bytes();
        assert_eq!(
            PublicKey::from_bytes(&mixed),
            Err(CryptoError::BadPublicKey)
        );
    }

    #[test]
    fn non_canonical_s_is_refused() {
        let key = SigningKey::from_seed(&[3; 32]);
        let pk = key.public_key();
        let mut sig = key.sign_bytes(b"m");
        pk.verify(b"m", &sig).unwrap();
        // S + L is the same scalar mod L but not canonical.
        let l: [u8; 32] = h("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
            .try_into()
            .unwrap();
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(sig[32 + i]) + u16::from(l[i]) + carry;
            sig[32 + i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(pk.verify(b"m", &sig), Err(CryptoError::BadSignature));
    }
}
