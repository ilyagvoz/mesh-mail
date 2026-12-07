//! What a link bundle to a newly linked device may carry (design §12.6
//! step 3, v1.4 row 34 (b)).
//!
//! A link bundle is sealed to the new device's KEM key, of the suite its
//! DeviceCert names, and carries the retained mailbox private keys (MEKs).
//! A private key is never sealed to a weaker key than its own suite: a
//! suite-2 MEK sealed to a suite-1 device key would be read by whoever
//! records the bundle and later breaks X25519, and with it every suite-2
//! message of that epoch. So a bundle to a suite-1 device leaves every
//! suite-2 MEK out; the device gets those by KeyShare once it renews to a
//! suite-2 DeviceCert.
//!
//! The linking flow itself (link channel, MAC, history archive) is not
//! built yet. Whatever builds the bundle takes its keys from
//! [`link_bundle_meks`], and checks them with [`check_link_bundle_meks`]
//! right before [`mm_crypto::keys::seal_link_bundle`], as
//! [`mm_crypto::keys::seal_key_share`] checks a key share.

use mm_crypto::kem::KemSecret;
use mm_crypto::keys::MailboxKey;
use mm_crypto::{CryptoError, Suite};

/// The held mailbox keys a link bundle to a device whose KEM key is of
/// suite `to` may carry, in the order held: every key of that suite or a
/// weaker one. A key of a stronger suite is left out.
pub fn link_bundle_meks<S: KemSecret + Clone>(
    held: &[MailboxKey<S>],
    to: Suite,
) -> Vec<MailboxKey<S>> {
    held.iter()
        .filter(|k| Suite::require_sealable_to(k.secret.suite(), to).is_ok())
        .cloned()
        .collect()
}

/// Fails with [`CryptoError::WeakerKey`] if any of `meks` may not go in a
/// link bundle sealed to a KEM key of suite `to`.
pub fn check_link_bundle_meks<S: KemSecret>(
    meks: &[MailboxKey<S>],
    to: Suite,
) -> Result<(), CryptoError> {
    meks.iter()
        .try_for_each(|k| Suite::require_sealable_to(k.secret.suite(), to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mm_crypto::OsRng;
    use mm_crypto::kem::AnyKemSecretKey;

    fn mek(suite: Suite, epoch: u64, rng: &mut OsRng) -> MailboxKey<AnyKemSecretKey> {
        MailboxKey {
            epoch,
            secret: AnyKemSecretKey::generate(suite, rng),
        }
    }

    /// Suite-1 keys go to a device of any suite: nothing is left out.
    #[test]
    fn suite_1_keys_go_to_every_device() {
        let mut rng = OsRng;
        let held = vec![mek(Suite::One, 1, &mut rng), mek(Suite::One, 2, &mut rng)];
        let kept = link_bundle_meks(&held, Suite::One);
        assert_eq!(kept.len(), 2);
        assert_eq!(check_link_bundle_meks(&kept, Suite::One), Ok(()));
    }

    /// Design v1.4 row 34 (b): a link bundle to a suite-1 device carries no
    /// suite-2 MEK; one to a suite-2 device carries them all.
    #[cfg(feature = "suite2")]
    #[test]
    fn a_link_bundle_to_a_suite_1_device_carries_no_suite_2_key() {
        use mm_crypto::kem::KemPublic as _;
        let mut rng = OsRng;
        let held = vec![
            mek(Suite::One, 1, &mut rng),
            mek(Suite::Two, 2, &mut rng),
            mek(Suite::One, 2, &mut rng),
            mek(Suite::Two, 3, &mut rng),
        ];
        let kids = |ks: &[MailboxKey<AnyKemSecretKey>]| -> Vec<_> {
            ks.iter().map(|k| k.public().kid()).collect()
        };

        let to_one = link_bundle_meks(&held, Suite::One);
        assert_eq!(kids(&to_one), kids(&[held[0].clone(), held[2].clone()]));
        assert!(to_one.iter().all(|k| k.secret.suite() == Suite::One));
        assert_eq!(check_link_bundle_meks(&to_one, Suite::One), Ok(()));

        let to_two = link_bundle_meks(&held, Suite::Two);
        assert_eq!(kids(&to_two), kids(&held));
        assert_eq!(check_link_bundle_meks(&to_two, Suite::Two), Ok(()));

        // The check refuses a bundle that names a suite-2 key for a suite-1
        // device, wherever it stands in the list.
        for i in [1, 3] {
            let bundle = vec![held[0].clone(), held[i].clone()];
            assert_eq!(
                check_link_bundle_meks(&bundle, Suite::One),
                Err(CryptoError::WeakerKey { secret: 2, to: 1 })
            );
        }
    }
}
