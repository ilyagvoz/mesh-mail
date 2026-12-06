//! X25519 keys for HPKE (suite 1: DHKEM(X25519, HKDF-SHA256)).

use std::fmt;

use mm_core::ids::{self, KeyAlg, Kid};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke;
use crate::rng::SecureRng;

/// An X25519 public key: a device KEM key, a mailbox key (MEK) or a node's
/// handshake, release or bundle key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KemPublicKey(pub [u8; 32]);

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemPublicKey({})", self.kid())
    }
}

impl KemPublicKey {
    pub fn from_slice(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(b.try_into().map_err(|_| CryptoError::BadPublicKey)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key id (`alg` = X25519).
    pub fn kid(&self) -> Kid {
        ids::kid(KeyAlg::X25519, &self.0)
    }
}

/// An X25519 private key. Wiped on drop; never printed.
#[derive(Clone)]
pub struct KemSecretKey {
    secret: StaticSecret,
}

impl fmt::Debug for KemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemSecretKey({})", self.public_key().kid())
    }
}

impl KemSecretKey {
    /// A new key, made as RFC 9180 `GenerateKeyPair` does: `DeriveKeyPair`
    /// of 32 random bytes.
    pub fn generate(rng: &mut impl SecureRng) -> Self {
        let ikm = Zeroizing::new(rng.bytes::<32>());
        hpke::derive_keypair(ikm.as_ref())
    }

    /// The key with these 32 secret bytes (clamped by X25519 when used).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            secret: StaticSecret::from(bytes),
        }
    }

    /// The secret bytes, for storage.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    pub fn public_key(&self) -> KemPublicKey {
        KemPublicKey(XPublicKey::from(&self.secret).to_bytes())
    }

    /// X25519 with `peer`, refusing an all-zero result (RFC 9180 §7.1.4).
    pub(crate) fn dh(&self, peer: &KemPublicKey) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let shared = self.secret.diffie_hellman(&XPublicKey::from(peer.0));
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributory);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}
