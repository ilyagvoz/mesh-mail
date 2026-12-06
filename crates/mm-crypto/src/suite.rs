//! Crypto suites (design §4.1, §4.4).
//!
//! Suite 1 is the only suite this build seals and opens. Suite 2 (HPKE with
//! the X-Wing hybrid KEM, draft-connolly-cfrg-xwing-kem) exists only as a
//! seam behind the `suite2` feature, which is off: every suite-2 operation
//! returns [`CryptoError::SuiteUnsupported`]. Key bundles, node keys and
//! sealed recipient lists carry their suite, so suite 2 can be added later
//! without changing the wire format.

use crate::error::CryptoError;

/// A crypto suite this build knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Suite {
    /// Ed25519; HPKE DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    /// ChaCha20-Poly1305.
    One = 1,
    /// Suite 1 with the X-Wing KEM. A stub in this build.
    #[cfg(feature = "suite2")]
    Two = 2,
}

impl Suite {
    /// The suite of a wire code, if this build can use it.
    pub fn from_code(code: u64) -> Result<Self, CryptoError> {
        match code {
            1 => Ok(Self::One),
            #[cfg(feature = "suite2")]
            2 => Ok(Self::Two),
            other => Err(CryptoError::SuiteUnsupported(other)),
        }
    }

    pub fn code(self) -> u64 {
        self as u64
    }

    /// Length of the KEM public key.
    pub fn kem_pk_len(self) -> usize {
        match self {
            Self::One => 32,
            #[cfg(feature = "suite2")]
            Self::Two => suite2::PK_LEN,
        }
    }

    /// Fails unless this build can seal and open with the suite.
    pub fn require_usable(self) -> Result<(), CryptoError> {
        match self {
            Self::One => Ok(()),
            #[cfg(feature = "suite2")]
            Self::Two => Err(CryptoError::SuiteUnsupported(2)),
        }
    }
}

/// The suite-2 seam. Sizes are those of X-Wing (draft-connolly-cfrg-xwing
/// -kem-11); the operations are not implemented.
/// The fixed length of a suite's KEM `enc` (`Nenc`), for every suite the
/// wire format knows, whether or not this build can use it: 32 bytes for
/// DHKEM(X25519) in suite 1, 1120 for X-Wing in suite 2.
pub fn enc_len_of(code: u64) -> Option<usize> {
    match code {
        1 => Some(32),
        2 => Some(1120),
        _ => None,
    }
}

#[cfg(feature = "suite2")]
pub mod suite2 {
    use crate::error::CryptoError;

    /// The requested HPKE KEM codepoint (draft-ietf-hpke-pq-05).
    pub const KEM_ID: u16 = 0x647a;
    /// X-Wing public key length.
    pub const PK_LEN: usize = 1216;
    /// X-Wing encapsulated key length.
    pub const ENC_LEN: usize = 1120;

    /// Suite-2 single-shot Seal: not available in this build.
    pub fn seal(
        _pk: &[u8],
        _info: &[u8],
        _aad: &[u8],
        _pt: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        Err(CryptoError::SuiteUnsupported(2))
    }

    /// Suite-2 single-shot Open: not available in this build.
    pub fn open(
        _sk: &[u8],
        _enc: &[u8],
        _ct: &[u8],
        _info: &[u8],
        _aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::SuiteUnsupported(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suite_codes() {
        assert_eq!(Suite::from_code(1), Ok(Suite::One));
        assert_eq!(Suite::One.kem_pk_len(), 32);
        assert!(Suite::One.require_usable().is_ok());
        assert_eq!(Suite::from_code(3), Err(CryptoError::SuiteUnsupported(3)));
        #[cfg(not(feature = "suite2"))]
        assert_eq!(Suite::from_code(2), Err(CryptoError::SuiteUnsupported(2)));
        #[cfg(feature = "suite2")]
        assert_eq!(
            Suite::from_code(2).unwrap().require_usable(),
            Err(CryptoError::SuiteUnsupported(2))
        );
    }
}
