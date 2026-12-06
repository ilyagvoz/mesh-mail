//! Release grants (design v1.2 §11.4, §11.5): K2 (or K3) sealed to one
//! device with an ephemeral key derived from the released key, the
//! device's DeliveryReceipt nonce and the device:
//!
//! - `ikmG = HKDF(salt = gnonce, ikm = K, info = "MM1-GRANT-EPH" ‖ device_kid ‖ msg_id ‖ which)`
//! - `grant = HPKE-Seal(device KEM pk, "MM1-GRANT" ‖ mesh ‖ device_kid ‖ msg_id ‖ which, "", K ‖ gnonce)`
//!   with the ephemeral key `DeriveKeyPair(ikmG)` in suite 1, and the
//!   encapsulation randomness `eseed` of `ikmG` in suite 2 (design v1.4 row
//!   24): the suite is the device certificate's
//! - `grant_hash = SHA-256(enc ‖ ct)`
//!
//! Anyone who holds K (the verifier derives it from `rs`) recomputes the
//! grant and checks the ReleaseReceipt's `grant_hash`.

use mm_core::MessageId;
use mm_core::ids::{Kid, MeshId, sha256};
use mm_core::types::{Sealed, Which};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::info;
use crate::kdf;
use crate::kem::{KemPublic, KemSecret};
use crate::wrap::Secret32;

/// Length of a DeliveryReceipt nonce.
pub const NONCE_LEN: usize = 16;

/// `ikmG` for one (key, device, DeliveryReceipt).
pub fn grant_ikm(
    k: &[u8; 32],
    gnonce: &[u8; NONCE_LEN],
    device: &Kid,
    msg_id: &MessageId,
    which: Which,
) -> Secret32 {
    kdf::hkdf::<32>(gnonce, &[k], &[&info::grant_eph(device, msg_id, which)])
}

/// Seals a grant (the home node, on Release or OpenRelease), to a device
/// KEM key of any suite this build has.
pub fn seal_grant(
    k: &[u8; 32],
    gnonce: &[u8; NONCE_LEN],
    which: Which,
    device: &Kid,
    device_kem: &impl KemPublic,
    mesh: &MeshId,
    msg_id: &MessageId,
) -> Result<Sealed, CryptoError> {
    let ikm = grant_ikm(k, gnonce, device, msg_id, which);
    let mut pt = Zeroizing::new([0u8; 32 + NONCE_LEN]);
    pt[..32].copy_from_slice(k);
    pt[32..].copy_from_slice(gnonce);
    device_kem.seal_derived(
        &info::grant(mesh, device, msg_id, which),
        b"",
        pt.as_ref(),
        ikm.as_ref(),
    )
}

/// `grant_hash = SHA-256(enc ‖ ct)`.
pub fn grant_hash(grant: &Sealed) -> [u8; 32] {
    sha256(&[&grant.enc, &grant.ct])
}

/// Opens a grant on the device: the released key and the nonce it carries.
pub fn open_grant(
    device_kem: &impl KemSecret,
    grant: &Sealed,
    mesh: &MeshId,
    device: &Kid,
    msg_id: &MessageId,
    which: Which,
) -> Result<(Secret32, [u8; NONCE_LEN]), CryptoError> {
    let pt = device_kem.open(grant, &info::grant(mesh, device, msg_id, which), b"")?;
    if pt.len() != 32 + NONCE_LEN {
        return Err(CryptoError::DecryptFailed);
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&pt[..32]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&pt[32..]);
    Ok((k, nonce))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::KemSecretKey;
    use crate::rng::SeededRng;

    #[test]
    fn grants_are_deterministic_and_bound() {
        let mut rng = SeededRng::from_u64(5);
        let dev = KemSecretKey::generate(&mut rng);
        let (mesh, kid, mid) = (MeshId([1; 32]), Kid([2; 32]), MessageId([3; 32]));
        let (k, nonce) = ([7; 32], [8; 16]);
        let g = seal_grant(&k, &nonce, Which::K2, &kid, &dev.public_key(), &mesh, &mid).unwrap();
        let again =
            seal_grant(&k, &nonce, Which::K2, &kid, &dev.public_key(), &mesh, &mid).unwrap();
        assert_eq!(g, again);
        let (got, n) = open_grant(&dev, &g, &mesh, &kid, &mid, Which::K2).unwrap();
        assert_eq!((*got, n), (k, nonce));
        // Another key, nonce, device or `which` gives another grant.
        for other in [
            seal_grant(
                &[9; 32],
                &nonce,
                Which::K2,
                &kid,
                &dev.public_key(),
                &mesh,
                &mid,
            )
            .unwrap(),
            seal_grant(
                &k,
                &[0; 16],
                Which::K2,
                &kid,
                &dev.public_key(),
                &mesh,
                &mid,
            )
            .unwrap(),
            seal_grant(&k, &nonce, Which::K3, &kid, &dev.public_key(), &mesh, &mid).unwrap(),
            seal_grant(
                &k,
                &nonce,
                Which::K2,
                &Kid([5; 32]),
                &dev.public_key(),
                &mesh,
                &mid,
            )
            .unwrap(),
        ] {
            assert_ne!(grant_hash(&other), grant_hash(&g));
        }
        // A K2 grant does not open as K3.
        assert!(open_grant(&dev, &g, &mesh, &kid, &mid, Which::K3).is_err());
    }
}
