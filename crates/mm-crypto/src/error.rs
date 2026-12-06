//! Errors. Messages never contain secret material.

use std::fmt;

use mm_core::FormatError;

/// Why a cryptographic operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// The object is not well formed.
    Format(FormatError),
    /// A public key is malformed, non-canonical or of small order.
    BadPublicKey,
    /// A signature does not verify under strict Ed25519 rules.
    BadSignature,
    /// The signer's key id is not the key used to verify.
    WrongSigner,
    /// The statement is for another mesh.
    WrongMesh,
    /// An HPKE or AEAD ciphertext does not open.
    DecryptFailed,
    /// A Diffie-Hellman result was all zero (a small-order public key).
    NonContributory,
    /// Padding is not the exact, canonical padding.
    BadPadding,
    /// A value does not match the one it must equal.
    Mismatch(&'static str),
    /// The input is too large for the operation.
    TooLarge(&'static str),
    /// An input is invalid for the operation.
    Invalid(&'static str),
    /// The crypto suite is not available in this build.
    SuiteUnsupported(u64),
    /// A private key of suite `secret` would be sealed to, or was found
    /// sealed to, a key of the weaker suite `to` (design v1.4 row 34 (b)).
    WeakerKey { secret: u64, to: u64 },
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => write!(f, "malformed object: {e}"),
            Self::BadPublicKey => f.write_str("invalid public key"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::WrongSigner => f.write_str("statement names a different signer"),
            Self::WrongMesh => f.write_str("statement belongs to another mesh"),
            Self::DecryptFailed => f.write_str("decryption failed"),
            Self::NonContributory => f.write_str("Diffie-Hellman result is all zero"),
            Self::BadPadding => f.write_str("invalid padding"),
            Self::Mismatch(what) => write!(f, "{what} does not match"),
            Self::TooLarge(what) => write!(f, "{what} is too large"),
            Self::Invalid(what) => write!(f, "invalid input: {what}"),
            Self::SuiteUnsupported(s) => write!(f, "crypto suite {s} is not supported"),
            Self::WeakerKey { secret, to } => write!(
                f,
                "a suite-{secret} private key is never sealed to a suite-{to} key"
            ),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<FormatError> for CryptoError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}
