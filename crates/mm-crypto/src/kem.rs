//! X25519 keys for HPKE (suite 1: DHKEM(X25519, HKDF-SHA256)), and the
//! suite-generic KEM keys the mail pipeline seals to and opens with
//! ([`KemPublic`], [`KemSecret`], [`AnyKemPublicKey`], [`AnyKemSecretKey`]).

use std::fmt;

use mm_core::ids::{self, KeyAlg, Kid};
use mm_core::types::Sealed;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke;
use crate::rng::SecureRng;
use crate::suite::Suite;
#[cfg(feature = "suite2")]
use crate::suite::suite2::{self, XWingPublicKey, XWingSecretKey};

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
    /// The key with these 32 bytes. Checks the length alone: a key of small
    /// order is refused where it would be used ([`hpke`]'s Seal and Open)
    /// and, where it is published, by [`Self::from_slice_published`].
    pub fn from_slice(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(b.try_into().map_err(|_| CryptoError::BadPublicKey)?))
    }

    /// The key with these 32 bytes, if it may be published in a KeyBundle,
    /// DeviceCert or NodeKeys record (design v1.4 row 34 (c)): besides the
    /// length, the point is not of small order, so that no sender ever
    /// holds a key it cannot seal to (its Seal would fail with
    /// [`CryptoError::NonContributory`] for ever). A
    /// [`CryptoError::BadPublicKey`] otherwise. No suite-1 byte changes: the
    /// key is kept exactly as given.
    pub fn from_slice_published(b: &[u8]) -> Result<Self, CryptoError> {
        let key = Self::from_slice(b)?;
        if !key.contributory() {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(key)
    }

    /// Whether X25519 with this point gives a non-zero shared secret: with
    /// any clamped scalar, a multiple of the cofactor, the result is all
    /// zero exactly for a point of small order (whatever its encoding: the
    /// top bit is ignored and `u` is read modulo p, so the non-canonical
    /// encodings of small-order points are caught too). The scalar is a
    /// fixed public constant: nothing secret is used.
    fn contributory(&self) -> bool {
        StaticSecret::from([0x5a; 32])
            .diffie_hellman(&XPublicKey::from(self.0))
            .was_contributory()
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

/// What the mail pipeline needs of a KEM public key, in every suite this
/// build can seal to (design v1.4 §4.1, §4.4): a device KEM key, a mailbox
/// key (MEK) or a node's release key. Implemented by the suite-1
/// [`KemPublicKey`], by the suite-2 X-Wing key (with the `suite2` feature)
/// and by [`AnyKemPublicKey`], which holds either. Each method is exactly
/// its suite's HPKE: for a suite-1 key, [`crate::hpke`]'s, byte for byte.
pub trait KemPublic: Clone + fmt::Debug {
    /// The private key type of the same family.
    type Secret: KemSecret;

    /// The key's suite.
    fn suite(&self) -> Suite;

    /// The key id (§3.4): alg X25519 in suite 1, X-Wing in suite 2.
    fn kid(&self) -> Kid;

    /// The public key's bytes, as a KeyBundle, DeviceCert or NodeKeys
    /// carries them.
    fn key_bytes(&self) -> &[u8];

    /// Single-shot HPKE Seal with fresh randomness.
    fn seal(
        &self,
        rng: &mut impl SecureRng,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Sealed, CryptoError>;

    /// Single-shot HPKE Seal whose encapsulation is derived from `ikm_e`
    /// (§11.3 wraps, §11.4 grants): `DeriveKeyPair(ikm_e)` in suite 1, the
    /// `eseed` of design v1.4 row 24 in suite 2. Whoever knows `ikm_e`
    /// recomputes it byte for byte.
    fn seal_derived(
        &self,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        ikm_e: &[u8],
    ) -> Result<Sealed, CryptoError>;
}

/// What the mail pipeline needs of a KEM private key, in every suite this
/// build can open: see [`KemPublic`].
pub trait KemSecret: Clone + fmt::Debug {
    /// The matching public key type.
    type Public: KemPublic;

    /// The key's suite.
    fn suite(&self) -> Suite;

    /// The public key.
    fn public(&self) -> Self::Public;

    /// Single-shot HPKE Open. An `enc` of another length than the suite's
    /// is [`CryptoError::DecryptFailed`].
    fn open(
        &self,
        sealed: &Sealed,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError>;

    /// HPKE `SetupBaseR`, for a capsule's key and nonce (§11.5).
    fn setup_receiver(&self, enc: &[u8], info: &[u8]) -> Result<hpke::Context, CryptoError>;

    /// The 32 private bytes, for a KeyShare (§12.5): the X25519 scalar in
    /// suite 1, the X-Wing seed in suite 2.
    fn secret_bytes(&self) -> Zeroizing<[u8; 32]>;
}

impl KemPublic for KemPublicKey {
    type Secret = KemSecretKey;

    fn suite(&self) -> Suite {
        Suite::One
    }

    fn kid(&self) -> Kid {
        KemPublicKey::kid(self)
    }

    fn key_bytes(&self) -> &[u8] {
        &self.0
    }

    fn seal(
        &self,
        rng: &mut impl SecureRng,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Sealed, CryptoError> {
        hpke::seal(rng, self, info, aad, pt)
    }

    fn seal_derived(
        &self,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        ikm_e: &[u8],
    ) -> Result<Sealed, CryptoError> {
        hpke::seal_derived(self, info, aad, pt, ikm_e)
    }
}

impl KemSecret for KemSecretKey {
    type Public = KemPublicKey;

    fn suite(&self) -> Suite {
        Suite::One
    }

    fn public(&self) -> KemPublicKey {
        self.public_key()
    }

    fn open(
        &self,
        sealed: &Sealed,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        hpke::open(self, sealed, info, aad)
    }

    fn setup_receiver(&self, enc: &[u8], info: &[u8]) -> Result<hpke::Context, CryptoError> {
        hpke::setup_receiver(self, enc, info)
    }

    fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.to_bytes()
    }
}

#[cfg(feature = "suite2")]
impl KemPublic for XWingPublicKey {
    type Secret = XWingSecretKey;

    fn suite(&self) -> Suite {
        Suite::Two
    }

    fn kid(&self) -> Kid {
        XWingPublicKey::kid(self)
    }

    fn key_bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn seal(
        &self,
        rng: &mut impl SecureRng,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Sealed, CryptoError> {
        suite2::seal(rng, self, info, aad, pt)
    }

    fn seal_derived(
        &self,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        ikm_e: &[u8],
    ) -> Result<Sealed, CryptoError> {
        suite2::seal_derived(self, info, aad, pt, ikm_e)
    }
}

#[cfg(feature = "suite2")]
impl KemSecret for XWingSecretKey {
    type Public = XWingPublicKey;

    fn suite(&self) -> Suite {
        Suite::Two
    }

    fn public(&self) -> XWingPublicKey {
        self.public_key().clone()
    }

    fn open(
        &self,
        sealed: &Sealed,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        suite2::open(self, sealed, info, aad)
    }

    fn setup_receiver(&self, enc: &[u8], info: &[u8]) -> Result<hpke::Context, CryptoError> {
        suite2::setup_receiver(self, enc, info)
    }

    fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.to_bytes()
    }
}

/// A KEM public key of any suite this build can seal to, as a KeyBundle,
/// DeviceCert or NodeKeys names it by suite: a sender whose recipients
/// have keys of different suites, or a verifier recomputing a grant to
/// whatever certificate a release carries, holds this.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum AnyKemPublicKey {
    /// A suite-1 X25519 key.
    One(KemPublicKey),
    /// A suite-2 X-Wing key (boxed: it holds the expanded ML-KEM key).
    #[cfg(feature = "suite2")]
    Two(Box<XWingPublicKey>),
}

impl fmt::Debug for AnyKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(k) => k.fmt(f),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.fmt(f),
        }
    }
}

impl From<KemPublicKey> for AnyKemPublicKey {
    fn from(k: KemPublicKey) -> Self {
        Self::One(k)
    }
}

#[cfg(feature = "suite2")]
impl From<XWingPublicKey> for AnyKemPublicKey {
    fn from(k: XWingPublicKey) -> Self {
        Self::Two(Box::new(k))
    }
}

impl AnyKemPublicKey {
    /// The public key that a KeyBundle (keys 17 and 18), a DeviceCert
    /// (keys 23 and 17) or a NodeKeys record names by suite code and bytes.
    /// A suite this build cannot seal to is
    /// [`CryptoError::SuiteUnsupported`]. A suite-2 key must be one that
    /// may be published (the Architect's look at pull request #15): its ML-KEM part canonical and
    /// its X25519 part not of small order; else
    /// [`CryptoError::BadPublicKey`]. A suite-1 key must be one that may be
    /// published too: 32 bytes, not of small order (design v1.4 row 34 (c),
    /// [`KemPublicKey::from_slice_published`]).
    pub fn from_suite_bytes(suite: u64, bytes: &[u8]) -> Result<Self, CryptoError> {
        match Suite::from_code(suite)? {
            Suite::One => Ok(Self::One(KemPublicKey::from_slice_published(bytes)?)),
            #[cfg(feature = "suite2")]
            Suite::Two => Ok(Self::Two(Box::new(XWingPublicKey::from_slice_published(
                bytes,
            )?))),
        }
    }
}

impl KemPublic for AnyKemPublicKey {
    type Secret = AnyKemSecretKey;

    fn suite(&self) -> Suite {
        match self {
            Self::One(k) => KemPublic::suite(k),
            #[cfg(feature = "suite2")]
            Self::Two(k) => KemPublic::suite(&**k),
        }
    }

    fn kid(&self) -> Kid {
        match self {
            Self::One(k) => KemPublic::kid(k),
            #[cfg(feature = "suite2")]
            Self::Two(k) => KemPublic::kid(&**k),
        }
    }

    fn key_bytes(&self) -> &[u8] {
        match self {
            Self::One(k) => k.key_bytes(),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.key_bytes(),
        }
    }

    fn seal(
        &self,
        rng: &mut impl SecureRng,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
    ) -> Result<Sealed, CryptoError> {
        match self {
            Self::One(k) => k.seal(rng, info, aad, pt),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.seal(rng, info, aad, pt),
        }
    }

    fn seal_derived(
        &self,
        info: &[u8],
        aad: &[u8],
        pt: &[u8],
        ikm_e: &[u8],
    ) -> Result<Sealed, CryptoError> {
        match self {
            Self::One(k) => k.seal_derived(info, aad, pt, ikm_e),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.seal_derived(info, aad, pt, ikm_e),
        }
    }
}

/// A KEM private key of any suite this build can open with: see
/// [`AnyKemPublicKey`]. Wiped on drop; never printed.
#[derive(Clone)]
pub enum AnyKemSecretKey {
    /// A suite-1 X25519 key.
    One(KemSecretKey),
    /// A suite-2 X-Wing key (boxed: it holds the expanded ML-KEM key).
    #[cfg(feature = "suite2")]
    Two(Box<XWingSecretKey>),
}

impl fmt::Debug for AnyKemSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::One(k) => k.fmt(f),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.fmt(f),
        }
    }
}

impl From<KemSecretKey> for AnyKemSecretKey {
    fn from(k: KemSecretKey) -> Self {
        Self::One(k)
    }
}

#[cfg(feature = "suite2")]
impl From<XWingSecretKey> for AnyKemSecretKey {
    fn from(k: XWingSecretKey) -> Self {
        Self::Two(Box::new(k))
    }
}

impl AnyKemSecretKey {
    /// A new key of `suite`, as that suite's `GenerateKeyPair` makes it.
    pub fn generate(suite: Suite, rng: &mut impl SecureRng) -> Self {
        match suite {
            Suite::One => Self::One(KemSecretKey::generate(rng)),
            #[cfg(feature = "suite2")]
            Suite::Two => Self::Two(Box::new(XWingSecretKey::generate(rng))),
        }
    }

    /// The key of `suite` with these 32 private bytes (see
    /// [`KemSecret::secret_bytes`]).
    pub fn from_suite_bytes(suite: Suite, bytes: [u8; 32]) -> Self {
        match suite {
            Suite::One => Self::One(KemSecretKey::from_bytes(bytes)),
            #[cfg(feature = "suite2")]
            Suite::Two => Self::Two(Box::new(XWingSecretKey::from_bytes(bytes))),
        }
    }
}

impl KemSecret for AnyKemSecretKey {
    type Public = AnyKemPublicKey;

    fn suite(&self) -> Suite {
        match self {
            Self::One(k) => KemSecret::suite(k),
            #[cfg(feature = "suite2")]
            Self::Two(k) => KemSecret::suite(&**k),
        }
    }

    fn public(&self) -> AnyKemPublicKey {
        match self {
            Self::One(k) => AnyKemPublicKey::One(k.public()),
            #[cfg(feature = "suite2")]
            Self::Two(k) => AnyKemPublicKey::Two(Box::new(k.public())),
        }
    }

    fn open(
        &self,
        sealed: &Sealed,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        match self {
            Self::One(k) => k.open(sealed, info, aad),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.open(sealed, info, aad),
        }
    }

    fn setup_receiver(&self, enc: &[u8], info: &[u8]) -> Result<hpke::Context, CryptoError> {
        match self {
            Self::One(k) => k.setup_receiver(enc, info),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.setup_receiver(enc, info),
        }
    }

    fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        match self {
            Self::One(k) => k.secret_bytes(),
            #[cfg(feature = "suite2")]
            Self::Two(k) => k.secret_bytes(),
        }
    }
}
