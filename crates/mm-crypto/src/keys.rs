//! User and device keys (design §5.1, §12.5): the device's signing and KEM
//! keys, and mailbox keys (MEKs) shared between a user's devices. The KEM
//! keys are suite 1's by default; any [`KemSecret`] serves, the suite-2
//! X-Wing key and [`crate::kem::AnyKemSecretKey`] included.

use mm_core::ids::{Kid, MeshId};
use mm_core::types::{KeyBundle, Sealed};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::info;
use crate::kem::{AnyKemSecretKey, KemPublic, KemSecret, KemSecretKey};
use crate::rng::SecureRng;
use crate::sig::{Signer as _, SigningKey};
use crate::suite::Suite;

/// A device's own keys: an Ed25519 signing key (its key id is the device
/// kid) and a KEM key for grants, key shares and links, of the suite its
/// DeviceCert names (X25519 in suite 1, the default).
#[derive(Debug)]
pub struct DeviceKeys<S = KemSecretKey> {
    pub signing: SigningKey,
    pub kem: S,
}

impl DeviceKeys {
    /// New suite-1 keys.
    pub fn generate(rng: &mut impl SecureRng) -> Self {
        Self {
            signing: SigningKey::generate(rng),
            kem: KemSecretKey::generate(rng),
        }
    }
}

impl<S: KemSecret> DeviceKeys<S> {
    pub fn kid(&self) -> Kid {
        self.signing.kid()
    }

    pub fn kem_public(&self) -> S::Public {
        self.kem.public()
    }
}

/// A user identity key (UIK). It signs the user's DeviceCerts and
/// KeyBundles and is held only by primary devices.
pub type IdentityKey = SigningKey;

/// One epoch's mailbox key, of the suite its KeyBundle names (X25519 in
/// suite 1, the default).
#[derive(Clone, Debug)]
pub struct MailboxKey<S = KemSecretKey> {
    pub epoch: u64,
    pub secret: S,
}

impl MailboxKey {
    /// A new suite-1 key.
    pub fn generate(rng: &mut impl SecureRng, epoch: u64) -> Self {
        Self {
            epoch,
            secret: KemSecretKey::generate(rng),
        }
    }
}

impl<S: KemSecret> MailboxKey<S> {
    pub fn public(&self) -> S::Public {
        self.secret.public()
    }

    /// The key id of the public key, as a recipient entry's or self copy's
    /// `mek` names it (design v1.3 §11.3; alg 0x02 in suite 1, 0x03 in
    /// suite 2).
    pub fn kid(&self) -> Kid {
        self.public().kid()
    }
}

/// The held mailbox key whose public key has key id `mek`, if any: the
/// device opens with exactly the key the entry names (design v1.3 §11.4).
/// The key id binds the suite, so a device that holds keys of both suites
/// finds the one of the entry's.
pub fn find_mek<'a, S: KemSecret>(
    held: &'a [MailboxKey<S>],
    mek: &Kid,
) -> Option<&'a MailboxKey<S>> {
    held.iter().find(|k| k.kid() == *mek)
}

/// Seals a mailbox private key to another device of the user: the
/// `(enc, ct)` of a KeyShare (§12.5). The share carries the MEK's 32
/// private bytes, and its KeyShare names the bundle, whose suite says how
/// to read them. The device KEM key must be of the MEK's suite or stronger
/// (design v1.4 row 34 (b)): a suite-2 MEK sealed to a suite-1 device key
/// would be read by whoever records the share and later breaks X25519, so
/// it is refused with [`CryptoError::WeakerKey`]; a device still on suite 1
/// gets no suite-2 MEK until it renews to a suite-2 DeviceCert.
pub fn seal_key_share(
    rng: &mut impl SecureRng,
    to_device_kem: &impl KemPublic,
    mesh: &MeshId,
    to_device: &Kid,
    mek: &MailboxKey<impl KemSecret>,
) -> Result<Sealed, CryptoError> {
    Suite::require_sealable_to(mek.secret.suite(), to_device_kem.suite())?;
    let sk = mek.secret.secret_bytes();
    to_device_kem.seal(
        rng,
        &info::kshare(mesh, to_device, mek.epoch)?,
        b"",
        sk.as_ref(),
    )
}

/// The 32 private bytes a KeyShare addressed to this device carries.
fn open_share_bytes(
    device_kem: &impl KemSecret,
    sealed: &Sealed,
    mesh: &MeshId,
    own_device: &Kid,
    epoch: u64,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let pt = device_kem.open(sealed, &info::kshare(mesh, own_device, epoch)?, b"")?;
    if pt.len() != 32 {
        return Err(CryptoError::DecryptFailed);
    }
    // Keep the private key's bytes in wiped memory until the key holds them.
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&pt);
    Ok(bytes)
}

/// Opens a KeyShare of a suite-1 MEK addressed to this device.
pub fn open_key_share(
    device_kem: &impl KemSecret,
    sealed: &Sealed,
    mesh: &MeshId,
    own_device: &Kid,
    epoch: u64,
) -> Result<MailboxKey, CryptoError> {
    let bytes = open_share_bytes(device_kem, sealed, mesh, own_device, epoch)?;
    Ok(MailboxKey {
        epoch,
        secret: KemSecretKey::from_bytes(*bytes),
    })
}

/// Opens a KeyShare addressed to this device as the private key of
/// `bundle`, the KeyBundle its KeyShare names (key 17): the key is of the
/// bundle's suite, which must be one this build has, and its public key
/// must be the bundle's (else [`CryptoError::Mismatch`]), so a share is
/// never taken for a key of another suite or epoch. A share of a bundle
/// whose suite is stronger than this device's KEM key breaks design v1.4
/// row 34 (b) and is refused before it is opened, with
/// [`CryptoError::WeakerKey`]: the device does not take a key that may
/// already be exposed to whoever breaks its weaker one.
pub fn open_key_share_for(
    device_kem: &impl KemSecret,
    sealed: &Sealed,
    mesh: &MeshId,
    own_device: &Kid,
    bundle: &KeyBundle,
) -> Result<MailboxKey<AnyKemSecretKey>, CryptoError> {
    let suite = Suite::from_code(bundle.suite)?;
    suite.require_usable()?;
    Suite::require_sealable_to(suite, device_kem.suite())?;
    let bytes = open_share_bytes(device_kem, sealed, mesh, own_device, bundle.epoch)?;
    let secret = AnyKemSecretKey::from_suite_bytes(suite, *bytes);
    let public = secret.public();
    if !bool::from(public.key_bytes().ct_eq(&bundle.mek_pk)) {
        return Err(CryptoError::Mismatch("the shared key is not the bundle's"));
    }
    Ok(MailboxKey {
        epoch: bundle.epoch,
        secret,
    })
}

/// Seals a link bundle to a newly linked device (§12.6):
/// `HPKE-Seal(new device KEM pk, info = "MM1-LINK" ‖ mesh_id ‖
/// new_device_kid, aad = channel id, bundle)`, in the suite of the new
/// device's KEM key, so the bundle (with the UIK and MEK private keys it
/// may carry) is post-quantum exactly when the device's DeviceCert is. The
/// bundle's contents and the MAC with the link secret are the client's,
/// which must leave out every private key of a stronger suite than the new
/// device's KEM key (design v1.4 row 34 (b)): check each with
/// [`Suite::require_sealable_to`], as [`seal_key_share`] does.
pub fn seal_link_bundle(
    rng: &mut impl SecureRng,
    new_device_kem: &impl KemPublic,
    mesh: &MeshId,
    new_device: &Kid,
    channel: &[u8],
    bundle: &[u8],
) -> Result<Sealed, CryptoError> {
    new_device_kem.seal(rng, &info::link(mesh, new_device), channel, bundle)
}

/// Opens a link bundle on the newly linked device (§12.6).
pub fn open_link_bundle(
    device_kem: &impl KemSecret,
    sealed: &Sealed,
    mesh: &MeshId,
    own_device: &Kid,
    channel: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    device_kem.open(sealed, &info::link(mesh, own_device), channel)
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
