//! Design v1.4 row 34 (c), for suite 1: a 32-byte X25519 key of small
//! order is refused when a KeyBundle or DeviceCert is verified, as a
//! suite-2 key that cannot be sealed to already is. No sender can seal to
//! such a key (its Seal is all-zero Diffie-Hellman, refused), so an outbox
//! that took it would wait for ever. No wire format or vector changes: an
//! honest key is read exactly as before.
//!
//! Row 34 (b), that a suite-2 MEK is never sealed to a suite-1 device key,
//! needs the `suite2` feature: see `suite2_pipeline.rs`.

use crate::common;

use common::*;
use mm_core::types::{DeviceCert, KeyBundle, NodeKeys};
use mm_crypto::kem::{AnyKemPublicKey, KemPublic};
use mm_crypto::sig::{Signer as _, SigningKey};
use mm_crypto::{CryptoError, KemPublicKey, trust};

const A: usize = 0;

/// Encodings of the X25519 points of small order (orders 1, 2, 4 and 8),
/// with the non-canonical encodings of the same points: `u` of p − 1, p
/// and p + 1, and the top bit set, which X25519 ignores.
fn small_order_points() -> Vec<[u8; 32]> {
    let hex32 = |s: &str| -> [u8; 32] { hex::decode(s).unwrap().try_into().unwrap() };
    let canonical = [
        // u = 0 (order 1 after X25519's reading; the identity's image).
        "0000000000000000000000000000000000000000000000000000000000000000",
        // u = 1 (order 4).
        "0100000000000000000000000000000000000000000000000000000000000000",
        // The two points of order 8.
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        // u = p − 1 (order 2).
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // u = p and u = p + 1: non-canonical encodings of u = 0 and u = 1.
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let mut points: Vec<[u8; 32]> = canonical.iter().map(|s| hex32(s)).collect();
    // The same points with the top bit set.
    for i in 0..canonical.len() {
        let mut p = points[i];
        p[31] |= 0x80;
        points.push(p);
    }
    points
}

#[test]
fn small_order_points_cannot_be_sealed_to() {
    let mut rng = mm_crypto::SeededRng::from_u64(0x34c);
    for point in small_order_points() {
        let pk = KemPublicKey(point);
        assert_eq!(
            pk.seal(&mut rng, b"info", b"", b"pt").unwrap_err(),
            CryptoError::NonContributory,
            "{}",
            hex::encode(point)
        );
        assert_eq!(
            KemPublicKey::from_slice_published(&point).unwrap_err(),
            CryptoError::BadPublicKey
        );
        assert_eq!(
            AnyKemPublicKey::from_suite_bytes(1, &point).unwrap_err(),
            CryptoError::BadPublicKey
        );
        // Reading the bytes alone, where nothing is published, still works:
        // the key is refused where it would be used.
        assert_eq!(KemPublicKey::from_slice(&point).unwrap(), pk);
    }
    // An honest key is read exactly as given.
    let honest = mm_crypto::KemSecretKey::generate(&mut rng).public_key();
    assert_eq!(
        KemPublicKey::from_slice_published(&honest.0).unwrap(),
        honest
    );
    assert_eq!(
        AnyKemPublicKey::from_suite_bytes(1, &honest.0).unwrap(),
        AnyKemPublicKey::One(honest)
    );
    // Wrong lengths stay refused.
    assert_eq!(
        KemPublicKey::from_slice_published(&[1; 31]).unwrap_err(),
        CryptoError::BadPublicKey
    );
}

#[test]
fn a_suite_1_key_bundle_of_small_order_is_refused() {
    let mut w = World::new(0x34b, 1, 1);
    let user = trust::verify_user_cert(&w.users[A].user_cert, &w.mesh, &w.dir, &w.limits).unwrap();
    // The world's own bundle, an honest suite-1 key, still verifies.
    let kb = trust::verify_key_bundle(&w.users[A].bundle, &user, &w.mesh, &w.limits).unwrap();
    assert_eq!(kb.body().mek_pk, w.users[A].mek.public().0.to_vec());
    let bundle = |w: &World, key: &[u8]| {
        w.sign_plain(
            &w.users[A].uik,
            KeyBundle {
                epoch: 2,
                suite: 1,
                mek_pk: key.to_vec(),
                not_before: T0_MS,
                not_after: T0_MS + DAY_MS,
            },
        )
    };
    for point in small_order_points() {
        assert_eq!(
            trust::verify_key_bundle(&bundle(&w, &point), &user, &w.mesh, &w.limits).unwrap_err(),
            CryptoError::BadPublicKey,
            "{}",
            hex::encode(point)
        );
    }
    let honest = mm_crypto::KemSecretKey::generate(&mut w.rng).public_key();
    assert!(trust::verify_key_bundle(&bundle(&w, &honest.0), &user, &w.mesh, &w.limits).is_ok());
}

#[test]
fn a_suite_1_device_cert_of_small_order_is_refused() {
    let mut w = World::new(0x34d, 1, 1);
    let user = trust::verify_user_cert(&w.users[A].user_cert, &w.mesh, &w.dir, &w.limits).unwrap();
    // The world's own device, an honest suite-1 key, still verifies.
    let d =
        trust::verify_device_cert(&w.users[A].devices[0].cert, &user, &w.mesh, &w.limits).unwrap();
    assert_eq!(
        d.kem,
        Some(AnyKemPublicKey::One(
            w.users[A].devices[0].keys.kem_public()
        ))
    );
    let cert = |w: &mut World, key: &[u8]| {
        let signing = SigningKey::generate(&mut w.rng);
        w.sign_plain(
            &w.users[A].uik,
            DeviceCert {
                device_pk: signing.public_key().to_bytes(),
                kem_pk: key.to_vec(),
                name: "new".to_owned(),
                primary: false,
                not_before: T0_MS,
                not_after: T0_MS + DAY_MS,
                mailbox: w.users[A].mailbox,
                suite: 1,
            },
        )
    };
    for point in small_order_points() {
        let c = cert(&mut w, &point);
        assert_eq!(
            trust::verify_device_cert(&c, &user, &w.mesh, &w.limits).unwrap_err(),
            CryptoError::BadPublicKey,
            "{}",
            hex::encode(point)
        );
    }
    let honest = mm_crypto::KemSecretKey::generate(&mut w.rng).public_key();
    let c = cert(&mut w, &honest.0);
    assert!(trust::verify_device_cert(&c, &user, &w.mesh, &w.limits).is_ok());
}

/// Row 34 (c) for a NodeKeys record: a release key of small order is
/// refused when the record is verified, and the key is read in the
/// record's own suite. A suite this build lacks is checked as before, and
/// its key is never read as an X25519 key.
#[test]
fn a_suite_1_release_key_of_small_order_is_refused() {
    let mut w = World::new(0x34e, 1, 1);
    let node = SigningKey::generate(&mut w.rng);
    let record = |w: &World, suite: u64, key: &[u8]| {
        w.sign_plain(
            &node,
            NodeKeys {
                epoch: 1,
                suite,
                handshake_pk: node.public_key().to_bytes().to_vec(),
                release_pk: key.to_vec(),
                not_before: T0_MS,
                not_after: T0_MS + DAY_MS,
                bundle_pk: key.to_vec(),
            },
        )
    };
    let verify = |obj| trust::verify_node_keys(&obj, &node.public_key(), &w.mesh, &w.limits);
    for point in small_order_points() {
        assert_eq!(
            verify(record(&w, 1, &point)).unwrap_err(),
            CryptoError::BadPublicKey,
            "{}",
            hex::encode(point)
        );
    }
    let honest = mm_crypto::KemSecretKey::generate(&mut w.rng).public_key();
    let nk = verify(record(&w, 1, &honest.0)).unwrap();
    assert_eq!(
        trust::node_release_key(nk.body()).unwrap(),
        AnyKemPublicKey::One(honest)
    );
    let unknown = verify(record(&w, 3, &honest.0)).unwrap();
    assert_eq!(
        trust::node_release_key(unknown.body()).unwrap_err(),
        CryptoError::SuiteUnsupported(3)
    );
    // Signed by another key: refused as before.
    let other = SigningKey::generate(&mut w.rng);
    assert!(
        trust::verify_node_keys(
            &record(&w, 1, &honest.0),
            &other.public_key(),
            &w.mesh,
            &w.limits
        )
        .is_err()
    );
}
