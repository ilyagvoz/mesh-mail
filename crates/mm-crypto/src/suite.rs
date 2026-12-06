//! Crypto suites (design §4.1, §4.4).
//!
//! Suite 1 is mandatory and the default. Suite 2 (suite 1 with the X-Wing
//! hybrid post-quantum KEM, draft-connolly-cfrg-xwing-kem) is built only
//! with the `suite2` feature, which is off by default; a mesh whose software
//! has it turns suite 2 on by Charter. Without the feature every suite-2 code
//! is [`CryptoError::SuiteUnsupported`], and the normal build graph and its
//! suite-1 output are unchanged. Key bundles, node keys and sealed recipient
//! lists carry their suite, so a mesh can move to suite 2 without a flag day.
//!
//! `suite2` holds the suite-2 HPKE (keys, Seal and Open, the
//! derived-ephemeral Seal). With the feature, the mail pipeline
//! ([`crate::seal`], [`crate::node`], [`crate::open`], grants, key shares,
//! capsules and evidence) seals to and opens with suite-2 keys through
//! [`crate::kem::KemPublic`] and [`crate::kem::KemSecret`], and
//! [`Suite::require_usable`] accepts suite 2.

use crate::error::CryptoError;

/// A crypto suite this build knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Suite {
    /// Ed25519; HPKE DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    /// ChaCha20-Poly1305.
    One = 1,
    /// Suite 1 with the X-Wing KEM (KEM 0x647a) in place of DHKEM(X25519).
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

    /// Length of the KEM `enc` (`Nenc`).
    pub fn enc_len(self) -> usize {
        match self {
            Self::One => crate::hpke::N_ENC,
            #[cfg(feature = "suite2")]
            Self::Two => suite2::ENC_LEN,
        }
    }

    /// The HPKE KEM id.
    pub fn kem_id(self) -> u16 {
        match self {
            Self::One => crate::hpke::KEM_ID,
            #[cfg(feature = "suite2")]
            Self::Two => suite2::KEM_ID,
        }
    }

    /// Whether the suite is stronger than `other`: suite 2's X-Wing is
    /// post-quantum, suite 1's X25519 is not. A private key is never sealed
    /// to a key of a weaker suite than its own (design v1.4 row 34 (b)).
    pub fn stronger_than(self, other: Suite) -> bool {
        self.code() > other.code()
    }

    /// Fails with [`CryptoError::WeakerKey`] when a private key of suite
    /// `secret` would be sealed to a key of the weaker suite `to`: whoever
    /// records the ciphertext and later breaks the weaker key would hold the
    /// stronger one (design v1.4 row 34 (b), §12.5, §12.6). A KeyShare of a
    /// suite-2 MEK goes only to a suite-2 device KEM key, and a link bundle
    /// to a suite-1 device carries no suite-2 private key.
    pub fn require_sealable_to(secret: Suite, to: Suite) -> Result<(), CryptoError> {
        if secret.stronger_than(to) {
            return Err(CryptoError::WeakerKey {
                secret: secret.code(),
                to: to.code(),
            });
        }
        Ok(())
    }

    /// Fails unless the mail pipeline can seal and open with the suite:
    /// every suite this build has, suite 2 only with the `suite2` feature
    /// (without it, [`Suite::from_code`] already refuses code 2).
    pub fn require_usable(self) -> Result<(), CryptoError> {
        match self {
            Self::One => Ok(()),
            #[cfg(feature = "suite2")]
            Self::Two => Ok(()),
        }
    }
}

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
pub mod suite2;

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
        {
            let two = Suite::from_code(2).unwrap();
            assert_eq!(two.code(), 2);
            assert_eq!(two.require_usable(), Ok(()));
            assert_eq!(two.kem_pk_len(), 1216);
            assert_eq!(two.enc_len(), 1120);
            assert_eq!(two.kem_id(), 0x647a);
        }
        assert!(!Suite::One.stronger_than(Suite::One));
        assert_eq!(Suite::require_sealable_to(Suite::One, Suite::One), Ok(()));
        #[cfg(feature = "suite2")]
        {
            assert!(Suite::Two.stronger_than(Suite::One));
            assert!(!Suite::One.stronger_than(Suite::Two));
            assert!(!Suite::Two.stronger_than(Suite::Two));
            assert_eq!(
                Suite::require_sealable_to(Suite::Two, Suite::One),
                Err(CryptoError::WeakerKey { secret: 2, to: 1 })
            );
            assert_eq!(Suite::require_sealable_to(Suite::One, Suite::Two), Ok(()));
            assert_eq!(Suite::require_sealable_to(Suite::Two, Suite::Two), Ok(()));
        }
        assert_eq!(Suite::One.enc_len(), 32);
        assert_eq!(Suite::One.kem_id(), 0x0020);
        for code in [1, 2] {
            if let Ok(s) = Suite::from_code(code) {
                assert_eq!(enc_len_of(code), Some(s.enc_len()));
            }
        }
    }
}
