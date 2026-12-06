//! User and device keys (design §5.1, §12.5): the device's signing and KEM
//! keys, and mailbox keys (MEKs) shared between a user's devices.

use mm_core::ids::{Kid, MeshId};
use mm_core::types::Sealed;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke;
use crate::info;
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::rng::SecureRng;
use crate::sig::{Signer as _, SigningKey};

/// A device's own keys: an Ed25519 signing key (its key id is the device
/// kid) and an X25519 KEM key for grants, key shares and links.
#[derive(Debug)]
pub struct DeviceKeys {
    pub signing: SigningKey,
    pub kem: KemSecretKey,
}

impl DeviceKeys {
    pub fn generate(rng: &mut impl SecureRng) -> Self {
        Self {
            signing: SigningKey::generate(rng),
            kem: KemSecretKey::generate(rng),
        }
    }

    pub fn kid(&self) -> Kid {
        self.signing.kid()
    }

    pub fn kem_public(&self) -> KemPublicKey {
        self.kem.public_key()
    }
}

/// A user identity key (UIK). It signs the user's DeviceCerts and
/// KeyBundles and is held only by primary devices.
pub type IdentityKey = SigningKey;

/// One epoch's mailbox key.
#[derive(Clone, Debug)]
pub struct MailboxKey {
    pub epoch: u64,
    pub secret: KemSecretKey,
}

impl MailboxKey {
    pub fn generate(rng: &mut impl SecureRng, epoch: u64) -> Self {
        Self {
            epoch,
            secret: KemSecretKey::generate(rng),
        }
    }

    pub fn public(&self) -> KemPublicKey {
        self.secret.public_key()
    }

    /// The key id of the public key, as a recipient entry's or self copy's
    /// `mek` names it (design v1.3 §11.3).
    pub fn kid(&self) -> Kid {
        self.public().kid()
    }
}

/// The held mailbox key whose public key has key id `mek`, if any: the
/// device opens with exactly the key the entry names (design v1.3 §11.4).
pub fn find_mek<'a>(held: &'a [MailboxKey], mek: &Kid) -> Option<&'a MailboxKey> {
    held.iter().find(|k| k.kid() == *mek)
}

/// Seals a mailbox private key to another device of the user: the
/// `(enc, ct)` of a KeyShare (§12.5).
pub fn seal_key_share(
    rng: &mut impl SecureRng,
    to_device_kem: &KemPublicKey,
    mesh: &MeshId,
    to_device: &Kid,
    mek: &MailboxKey,
) -> Result<Sealed, CryptoError> {
    let sk = mek.secret.to_bytes();
    hpke::seal(
        rng,
        to_device_kem,
        &info::kshare(mesh, to_device, mek.epoch)?,
        b"",
        sk.as_ref(),
    )
}

/// Opens a KeyShare addressed to this device.
pub fn open_key_share(
    device_kem: &KemSecretKey,
    sealed: &Sealed,
    mesh: &MeshId,
    own_device: &Kid,
    epoch: u64,
) -> Result<MailboxKey, CryptoError> {
    let pt = hpke::open(
        device_kem,
        sealed,
        &info::kshare(mesh, own_device, epoch)?,
        b"",
    )?;
    if pt.len() != 32 {
        return Err(CryptoError::DecryptFailed);
    }
    // Keep the private key's bytes in wiped memory until the key holds them.
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&pt);
    Ok(MailboxKey {
        epoch,
        secret: KemSecretKey::from_bytes(*bytes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    #[test]
    fn key_share_round_trip() {
        let mut rng = SeededRng::from_u64(3);
        let mesh = MeshId([1; 32]);
        let other = DeviceKeys::generate(&mut rng);
        let mek = MailboxKey::generate(&mut rng, 7);
        let sealed =
            seal_key_share(&mut rng, &other.kem_public(), &mesh, &other.kid(), &mek).unwrap();
        let got = open_key_share(&other.kem, &sealed, &mesh, &other.kid(), 7).unwrap();
        assert_eq!(got.public(), mek.public());
        // Bound to the epoch and the device.
        assert!(open_key_share(&other.kem, &sealed, &mesh, &other.kid(), 8).is_err());
        assert!(open_key_share(&other.kem, &sealed, &mesh, &Kid([0; 32]), 7).is_err());
    }
}
