//! Keys, end-to-end encryption, signatures and signed receipts for Mesh Mail
//! (protocol suite 1, and suite 2 behind the `suite2` feature; design v1.2 §4, §5, §11, §12.5).
//! A message is sealed in its recipients' suite; [`kem`] holds the
//! suite-generic key traits the pipeline is written over.
//!
//! - [`sig`]: strict Ed25519 and signed statements; [`sig::Signer`] is the
//!   seam for hardware keys and the FROST mesh root.
//! - [`hpke`]: HPKE base mode for suite 1, with the derived-ephemeral Seal
//!   the wraps and grants need, checked against RFC 9180.
//! - [`seal`], [`node`], [`open`]: the sender's sealing, the nodes' filing
//!   and release, and the recipient device's checks and decryption.
//! - [`wrap`], [`grant`], [`body`], [`pad`], [`info`]: the pieces they share.
//! - [`receipt`]: read receipts and capsules; [`chain`]: the evidence log;
//!   [`evidence`]: the evidence checker with the re-seal and grant checks.
//! - [`trust`]: the [`trust::Directory`] seam through which signers are
//!   judged (the admission task supplies the real one).
//! - [`attach`]: attachment STREAM encryption and Merkle roots.
//! - [`suite`]: suite codes; `suite::suite2` is the suite-2 HPKE with the
//!   X-Wing post-quantum KEM, built with the `suite2` feature (off by
//!   default), which the whole pipeline uses for suite-2 keys.
//!
//! No other crate should call a primitive directly (§4.5).

pub mod attach;
pub mod body;
pub mod chain;
pub mod error;
pub mod evidence;
pub mod grant;
pub mod hpke;
pub mod info;
pub mod kdf;
pub mod kem;
pub mod keys;
pub mod node;
pub mod open;
pub mod pad;
pub mod receipt;
pub mod rng;
pub mod seal;
pub mod sig;
pub mod suite;
pub mod trust;
pub mod wrap;

pub use error::CryptoError;
pub use kem::{KemPublicKey, KemSecretKey};
pub use keys::{DeviceKeys, MailboxKey};
#[cfg(any(test, feature = "test-rng"))]
pub use rng::SeededRng;
pub use rng::{OsRng, SecureRng};
pub use sig::{PublicKey, Signer, SigningKey, Verified};
pub use suite::Suite;
pub use trust::{Directory, StaticDirectory};
