//! Errors of the admission layer.

use std::fmt;

use crate::cbor::CborError;

/// Why an object, a kit or an authentication message was refused.
///
/// The text is for operators' logs only. It never goes back to a peer that
/// has not authenticated: a refused session gets the bare close code 0x10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not strict CBOR (design §3.1).
    Cbor(CborError),
    /// Larger than the limit for its kind, checked before decoding.
    TooLarge { len: usize, limit: usize },
    /// Well-formed CBOR, but not the object it claims to be.
    Malformed(&'static str),
    /// A type code this layer does not handle.
    UnknownType(u64),
    /// The object belongs to another mesh.
    WrongMesh,
    /// A public key that is not canonical, is small-order or has torsion.
    BadPublicKey,
    /// A signature that does not verify under strict rules.
    BadSignature,
    /// The signing key is not known yet; the object is held as pending.
    UnknownSigner,
    /// The signer is known but may not sign this statement.
    NotAuthorised(&'static str),
    /// A rule of design §6 is broken.
    Invalid(&'static str),
    /// Over a bound that the object's own content breaks, whoever judges
    /// it (design v1.4 row 35 (c), §8.2): a PeerRecord over its size or
    /// counts, a NodeKeys key of the wrong length.
    OverBound(&'static str),
    /// A feature of the design this build does not implement yet.
    Unsupported(&'static str),
    /// Encryption or decryption failed.
    Crypto(&'static str),
    /// A join kit's key 7 cannot stay within its bound: the groups the
    /// kit's own provenance relies on pass it alone, the largest of them
    /// that of `subject` (design §6.7, v1.4 row 33 (c)). The root's
    /// Revocation of that key shrinks its group to the root's own.
    KitTooLarge {
        subject: crate::ids::Kid,
        len: usize,
        limit: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cbor(e) => write!(f, "bad CBOR: {e}"),
            Self::TooLarge { len, limit } => write!(f, "{len} bytes is over the limit of {limit}"),
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::UnknownType(t) => write!(f, "type {t} is not handled here"),
            Self::WrongMesh => f.write_str("statement of another mesh"),
            Self::BadPublicKey => f.write_str("invalid public key"),
            Self::BadSignature => f.write_str("signature does not verify"),
            Self::UnknownSigner => f.write_str("signing key not known yet"),
            Self::NotAuthorised(why) => write!(f, "signer not authorised: {why}"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::OverBound(what) => write!(f, "over its bound: {what}"),
            Self::Unsupported(what) => write!(f, "not supported in this build: {what}"),
            Self::Crypto(what) => write!(f, "crypto failure: {what}"),
            Self::KitTooLarge {
                subject,
                len,
                limit,
            } => write!(
                f,
                "kit key 7 needs {len} bytes, over its {limit}; the largest group it cannot leave out is {subject}'s"
            ),
        }
    }
}

impl Error {
    /// Whether a peer that sent an object refused with this error is
    /// charged for it under `peer_junk_budget` (design §9.4 "Junk budget",
    /// v1.4 row 35 (f)): only a refusal on the object's content alone,
    /// which every node judges alike (malformed, a bad signature, a
    /// PeerRecord over its size or counts, a NodeKeys key of the wrong
    /// length). A refusal that reads the clock or what the receiver holds
    /// never counts, so a clock off by more than an hour or a sync in
    /// progress never makes an honest peer junk.
    pub fn counts_as_junk(&self) -> bool {
        matches!(
            self,
            Self::Cbor(_) | Self::Malformed(_) | Self::BadSignature | Self::OverBound(_)
        )
    }
}

impl std::error::Error for Error {}

impl From<CborError> for Error {
    fn from(e: CborError) -> Self {
        Self::Cbor(e)
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
