//! Suite 2: HPKE base mode (RFC 9180) with the X-Wing hybrid KEM, HKDF-SHA256
//! and ChaCha20-Poly1305 (KEM 0x647a, KDF 0x0001, AEAD 0x0003; design §4.4).
//!
//! X-Wing combines X25519 with ML-KEM-768 (FIPS 203): a ciphertext stays
//! secret while either part holds, so mail keys sealed here resist a future
//! quantum computer ("harvest now, decrypt later") and lose nothing against
//! today's attackers. The KEM is RustCrypto's `x-wing` crate over its
//! `ml-kem`; it is draft-connolly-cfrg-xwing-kem, the same KEM as
//! MLKEM768-X25519 in draft-ietf-hpke-pq, which fixes its HPKE use:
//!
//! - keys are fixed-length byte strings: a 32-byte private seed and a
//!   1216-byte public key (ML-KEM-768 key ‖ X25519 key); `enc` is the
//!   1120-byte X-Wing ciphertext;
//! - `DeriveKeyPair(ikm)` = the key of seed
//!   `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` under the KEM
//!   suite id `"KEM" ‖ 0x647a`;
//! - the key schedule is RFC 9180's, with suite id
//!   `"HPKE" ‖ 0x647a ‖ 0x0001 ‖ 0x0003`, exactly as suite 1 with another
//!   KEM id.
//!
//! The design's derived-ephemeral Seal (§11.3 wraps, §11.4 grants) needs an
//! encapsulation that whoever holds the derivation secret can repeat. In
//! suite 1 that is the ephemeral key `DeriveKeyPair(ikmE)`. X-Wing has no
//! ephemeral key pair to derive; its encapsulation takes 64 random bytes
//! (`eseed`: 32 for ML-KEM, 32 for the X25519 ephemeral). This module
//! derives them from the same 32-byte `ikmE`:
//! `eseed = SHAKE256.LabeledDerive(ikmE, "MM1-ESEED", "", 64)` under the KEM
//! suite id. `ikmE` is secret, uniform and used for one Seal, so `eseed` is
//! too, and the Seal is as safe as one with fresh randomness.
//!
//! Both sides refuse an X25519 part that gives an all-zero shared secret, as
//! suite 1 does (RFC 9180 §7.1.4): the sender before it encapsulates, the
//! recipient through the `x-wing` key that rejects non-contributory input.
//! An ML-KEM public key that fails the FIPS 203 §7.2 modulus check is not a
//! key. A tampered ML-KEM ciphertext decapsulates to an unrelated secret
//! (implicit rejection), so the AEAD then fails.
//!
//! Checked against the X-Wing specification's vectors, the draft-ietf-hpke-pq
//! vectors for KEM 0x647a, and the independent `hpke` crate in both
//! directions; see this module's tests and `tests/suite2.rs`.

use std::fmt;

use mm_core::ids::{self, KeyAlg, Kid};
use mm_core::types::Sealed;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport,
    TryDecapsulate, TryKeyInit,
};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::hpke::Context;
use crate::rng::SecureRng;

/// The HPKE KEM codepoint requested for X-Wing (draft-ietf-hpke-pq-05).
pub const KEM_ID: u16 = 0x647a;
/// X-Wing public key length (`Npk`): ML-KEM-768 key ‖ X25519 key.
pub const PK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// X-Wing private key length (`Nsk`): the seed both parts are expanded from.
pub const SK_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE;
/// X-Wing encapsulated key length (`Nenc`): ML-KEM-768 ciphertext ‖ X25519
/// ephemeral public key.
pub const ENC_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// Randomness one encapsulation takes.
pub const ESEED_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

const _: () = assert!(PK_LEN == 1216 && SK_LEN == 32 && ENC_LEN == 1120 && ESEED_LEN == 64);

/// Length of the ML-KEM-768 part of a public key; the X25519 key follows.
const ML_KEM_PK_LEN: usize = 1184;

const KEM_SUITE_ID: &[u8] = b"KEM\x64\x7a";
const HPKE_SUITE_ID: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";

/// `SHAKE256.LabeledDerive(ikm, label, context = "", L)` under the KEM suite
/// id (draft-ietf-hpke-pq, after draft-ietf-hpke-hpke): SHAKE256 of
/// `ikm ‖ "HPKE-v1" ‖ suite_id ‖ u16(len(label)) ‖ label ‖ u16(L) ‖ context`.
fn labeled_derive<const L: usize>(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; L]> {
    const { assert!(L <= u16::MAX as usize) };
    let label_len = u16::try_from(label.len()).expect("labels are short constants");
    let mut h = Shake256::default();
    h.update(ikm);
    h.update(b"HPKE-v1");
    h.update(KEM_SUITE_ID);
    h.update(&label_len.to_be_bytes());
    h.update(label);
    h.update(&(L as u16).to_be_bytes());
    let mut out = Zeroizing::new([0u8; L]);
    h.finalize_xof().read(out.as_mut());
    out
}

/// An X-Wing public key: a suite-2 device KEM key, mailbox key (MEK) or node
/// release, handshake or bundle key.
#[derive(Clone)]
pub struct XWingPublicKey {
    bytes: Box<[u8; PK_LEN]>,
    ek: EncapsulationKey,
}

impl PartialEq for XWingPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for XWingPublicKey {}

impl std::hash::Hash for XWingPublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingPublicKey({})", self.kid())
    }
}

impl XWingPublicKey {
    /// The key with these 1216 bytes. Refuses another length and an ML-KEM
    /// key that is not canonical (a coefficient of `q` or more).
    pub fn from_slice(b: &[u8]) -> Result<Self, CryptoError> {
        let bytes: Box<[u8; PK_LEN]> =
            Box::new(b.try_into().map_err(|_| CryptoError::BadPublicKey)?);
        let ek = EncapsulationKey::new_from_slice(bytes.as_slice())
            .map_err(|_| CryptoError::BadPublicKey)?;
        Ok(Self { bytes, ek })
    }

    /// The key with these 1216 bytes, if it may be published in a KeyBundle,
    /// DeviceCert or NodeKeys record (the Architect's look at pull request
    /// #15): besides
    /// [`Self::from_slice`]'s checks, its X25519 part is not of small order,
    /// so that no sender ever holds a key it cannot seal to. A
    /// [`CryptoError::BadPublicKey`] otherwise.
    pub fn from_slice_published(b: &[u8]) -> Result<Self, CryptoError> {
        let key = Self::from_slice(b)?;
        if !key.x25519_contributory() {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(key)
    }

    /// Whether the X25519 part gives a non-zero shared secret: X25519 with
    /// any clamped scalar, a multiple of the cofactor, is all zero exactly
    /// for a point of small order.
    fn x25519_contributory(&self) -> bool {
        StaticSecret::from([0x5a; 32])
            .diffie_hellman(&self.x25519())
            .was_contributory()
    }

    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        &self.bytes
    }

    /// The key id (`alg` = X-Wing, 0x03; §3.4).
    pub fn kid(&self) -> Kid {
        ids::kid(KeyAlg::XWing, self.bytes.as_slice())
    }

    fn x25519(&self) -> XPublicKey {
        let mut x = [0u8; 32];
        x.copy_from_slice(&self.bytes[ML_KEM_PK_LEN..]);
        XPublicKey::from(x)
    }
}

/// An X-Wing private key: the 32-byte seed, expanded into its ML-KEM-768 and
/// X25519 keys. Wiped on drop; never printed.
#[derive(Clone)]
pub struct XWingSecretKey {
    dk: DecapsulationKeyRejectNonContrib,
    pk: XWingPublicKey,
}

impl fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingSecretKey({})", self.pk.kid())
    }
}

impl XWingSecretKey {
    /// A new key from 32 random bytes (X-Wing `GenerateKeyPair`).
    pub fn generate(rng: &mut impl SecureRng) -> Self {
        let seed = Zeroizing::new(rng.bytes::<SK_LEN>());
        Self::from_bytes(*seed)
    }

    /// The key with this 32-byte seed.
    pub fn from_bytes(seed: [u8; SK_LEN]) -> Self {
        let dk = DecapsulationKeyRejectNonContrib::from(seed);
        let ek = dk.encapsulation_key().clone();
        let mut bytes = Box::new([0u8; PK_LEN]);
        bytes.copy_from_slice(&ek.to_bytes());
        Self {
            dk,
            pk: XWingPublicKey { bytes, ek },
        }
    }

    /// The seed, for storage.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SK_LEN]> {
        let mut key = self.dk.to_bytes();
        let mut out = Zeroizing::new([0u8; SK_LEN]);
        out.copy_from_slice(&key);
        key.zeroize();
        out
    }

    pub fn public_key(&self) -> &XWingPublicKey {
        &self.pk
    }
}

/// `DeriveKeyPair(ikm)` for X-Wing in HPKE (draft-ietf-hpke-pq §4.5).
pub fn derive_keypair(ikm: &[u8]) -> XWingSecretKey {
    let seed = labeled_derive::<SK_LEN>(ikm, b"DeriveKeyPair");
    XWingSecretKey::from_bytes(*seed)
}

/// The encapsulation randomness of a derived-ephemeral Seal (module docs).
/// Public only for vectors (`test-rng`); callers use [`seal_derived`].
#[cfg(any(test, feature = "test-rng"))]
pub fn derive_eseed(ikm_e: &[u8]) -> Zeroizing<[u8; ESEED_LEN]> {
    eseed_of(ikm_e)
}

fn eseed_of(ikm_e: &[u8]) -> Zeroizing<[u8; ESEED_LEN]> {
    labeled_derive::<ESEED_LEN>(ikm_e, b"MM1-ESEED")
}

/// `Encap(pkR)` with the encapsulation randomness `eseed`.
fn encap(
    pk_r: &XWingPublicKey,
    eseed: &[u8; ESEED_LEN],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError> {
    // Refuse a small-order X25519 part before using it: its shared secret
    // would be all zero, as suite 1 refuses (RFC 9180 §7.1.4). The scalar is
    // the ephemeral X-Wing itself uses for this encapsulation.
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&eseed[32..]);
    // `StaticSecret` wipes itself on drop.
    let ek_x = StaticSecret::from(*scalar);
    if !ek_x.diffie_hellman(&pk_r.x25519()).was_contributory() {
        return Err(CryptoError::NonContributory);
    }
    drop(ek_x);
    // Built in place from a reference, so no unwiped copy of `eseed` is left.
    let mut randomness =
        TryFrom::try_from(eseed.as_slice()).expect("eseed has the X-Wing randomness length");
    let (ct, mut ss) = pk_r.ek.encapsulate_deterministic(&randomness);
    randomness.zeroize();
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(&ss);
    ss.zeroize();
    Ok((shared, ct.to_vec()))
}

/// `Decap(enc, skR)`.
fn decap(enc: &[u8], sk_r: &XWingSecretKey) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ct = Ciphertext::try_from(enc).map_err(|_| CryptoError::DecryptFailed)?;
    let mut ss = sk_r
        .dk
        .try_decapsulate(&ct)
        .map_err(|_| CryptoError::NonContributory)?;
    let mut shared = Zeroizing::new([0u8; 32]);
    shared.copy_from_slice(&ss);
    ss.zeroize();
    Ok(shared)
}

/// `SetupBaseS` with the encapsulation randomness `eseed`. Public only for
/// vectors (`test-rng`): `eseed` must be uniform and never reused.
#[cfg(any(test, feature = "test-rng"))]
pub fn setup_sender_derand(
    pk_r: &XWingPublicKey,
    info: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<(Vec<u8>, Context), CryptoError> {
    sender_derand(pk_r, info, eseed)
}

fn sender_derand(
    pk_r: &XWingPublicKey,
    info: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<(Vec<u8>, Context), CryptoError> {
    let (shared, enc) = encap(pk_r, eseed)?;
    Ok((enc, Context::key_schedule_for(HPKE_SUITE_ID, &shared, info)))
}

/// `SetupBaseS` whose encapsulation randomness is derived from `ikm_e`.
pub fn setup_sender_derived(
    pk_r: &XWingPublicKey,
    info: &[u8],
    ikm_e: &[u8],
) -> Result<(Vec<u8>, Context), CryptoError> {
    sender_derand(pk_r, info, &eseed_of(ikm_e))
}

/// `SetupBaseR`. `enc` must be exactly [`ENC_LEN`] bytes.
pub fn setup_receiver(
    sk_r: &XWingSecretKey,
    enc: &[u8],
    info: &[u8],
) -> Result<Context, CryptoError> {
    if enc.len() != ENC_LEN {
        return Err(CryptoError::DecryptFailed);
    }
    let shared = decap(enc, sk_r)?;
    Ok(Context::key_schedule_for(HPKE_SUITE_ID, &shared, info))
}

/// Single-shot Seal with the encapsulation randomness `eseed`. Public only
/// for vectors (`test-rng`).
#[cfg(any(test, feature = "test-rng"))]
pub fn seal_derand(
    pk_r: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<Sealed, CryptoError> {
    seal_with(pk_r, info, aad, pt, eseed)
}

fn seal_with(
    pk_r: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    eseed: &[u8; ESEED_LEN],
) -> Result<Sealed, CryptoError> {
    let (enc, mut ctx) = sender_derand(pk_r, info, eseed)?;
    Ok(Sealed {
        enc,
        ct: ctx.seal(aad, pt)?,
    })
}

/// Single-shot Seal whose encapsulation randomness is derived from `ikm_e`.
/// Anyone who knows `ikm_e`, the recipient's public key and the inputs can
/// recompute the result exactly. `ikm_e` must be secret, uniformly random
/// and used for one Seal only.
pub fn seal_derived(
    pk_r: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    ikm_e: &[u8],
) -> Result<Sealed, CryptoError> {
    seal_with(pk_r, info, aad, pt, &eseed_of(ikm_e))
}

/// Single-shot Seal with fresh randomness.
pub fn seal(
    rng: &mut impl SecureRng,
    pk_r: &XWingPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Sealed, CryptoError> {
    let eseed = Zeroizing::new(rng.bytes::<ESEED_LEN>());
    seal_with(pk_r, info, aad, pt, &eseed)
}

/// Single-shot Open.
pub fn open(
    sk_r: &XWingSecretKey,
    sealed: &Sealed,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    setup_receiver(sk_r, &sealed.enc, info)?.open(aad, &sealed.ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    /// Length of the ML-KEM-768 part of `enc`; the X25519 ephemeral follows.
    const ML_KEM_CT_LEN: usize = 1088;

    fn pair(seed: u64) -> (SeededRng, XWingSecretKey) {
        let mut rng = SeededRng::from_u64(seed);
        let sk = XWingSecretKey::generate(&mut rng);
        (rng, sk)
    }

    #[test]
    fn sizes_and_key_round_trip() {
        let (mut rng, sk) = pair(1);
        let pk = sk.public_key();
        assert_eq!(pk.as_bytes().len(), 1216);
        let again = XWingSecretKey::from_bytes(*sk.to_bytes());
        assert_eq!(again.public_key(), pk);
        assert_eq!(XWingPublicKey::from_slice(pk.as_bytes()).unwrap(), *pk);
        assert_eq!(pk.kid(), ids::kid(KeyAlg::XWing, pk.as_bytes()));
        let sealed = seal(&mut rng, pk, b"info", b"aad", b"secret").unwrap();
        assert_eq!(sealed.enc.len(), ENC_LEN);
        assert_eq!(sealed.ct.len(), 6 + crate::hpke::N_TAG);
        // The secret never shows in debug output.
        let shown = format!("{sk:?}");
        assert!(!shown.contains(&hex::encode(sk.to_bytes().as_ref())));
    }

    #[test]
    fn round_trip_and_failures() {
        let (mut rng, sk) = pair(2);
        let pk = sk.public_key().clone();
        let sealed = seal(&mut rng, &pk, b"info", b"aad", b"secret").unwrap();
        assert_eq!(
            open(&sk, &sealed, b"info", b"aad").unwrap().as_slice(),
            b"secret"
        );
        assert_eq!(
            open(&sk, &sealed, b"other", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
        assert_eq!(
            open(&sk, &sealed, b"info", b"x"),
            Err(CryptoError::DecryptFailed)
        );
        let (_, other) = pair(3);
        assert_eq!(
            open(&other, &sealed, b"info", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
        let mut ct = sealed.clone();
        ct.ct[0] ^= 1;
        assert_eq!(
            open(&sk, &ct, b"info", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
        // A changed byte in either part of `enc` gives another shared secret.
        for at in [0, ML_KEM_CT_LEN - 1, ML_KEM_CT_LEN, ENC_LEN - 1] {
            let mut enc = sealed.clone();
            enc.enc[at] ^= 0x40;
            assert_eq!(
                open(&sk, &enc, b"info", b"aad"),
                Err(CryptoError::DecryptFailed),
                "enc byte {at}"
            );
        }
        for len in [0, 32, ENC_LEN - 1, ENC_LEN + 1] {
            let mut enc = sealed.clone();
            enc.enc.resize(len, 0);
            assert_eq!(
                open(&sk, &enc, b"info", b"aad"),
                Err(CryptoError::DecryptFailed)
            );
        }
    }

    #[test]
    fn derived_seal_is_reproducible() {
        let (_, sk) = pair(4);
        let pk = sk.public_key();
        let a = seal_derived(pk, b"i", b"a", b"pt", &[7; 32]).unwrap();
        let b = seal_derived(pk, b"i", b"a", b"pt", &[7; 32]).unwrap();
        assert_eq!(a, b);
        let c = seal_derived(pk, b"i", b"a", b"pt", &[8; 32]).unwrap();
        assert_ne!(a.enc, c.enc);
        assert_eq!(open(&sk, &a, b"i", b"a").unwrap().as_slice(), b"pt");
        // The derivation is the documented one.
        assert_eq!(
            seal_derand(pk, b"i", b"a", b"pt", &derive_eseed(&[7; 32])).unwrap(),
            a
        );
    }

    #[test]
    fn malformed_public_keys_are_refused() {
        let (_, sk) = pair(5);
        let good = sk.public_key().as_bytes().to_vec();
        for len in [0, 32, PK_LEN - 1, PK_LEN + 1] {
            let mut b = good.clone();
            b.resize(len, 0);
            assert_eq!(
                XWingPublicKey::from_slice(&b),
                Err(CryptoError::BadPublicKey)
            );
        }
        // An ML-KEM coefficient of q = 3329 or more (12-bit 0xfff) is not
        // canonical (FIPS 203 §7.2).
        let mut b = good.clone();
        b[0] = 0xff;
        b[1] |= 0x0f;
        assert_eq!(
            XWingPublicKey::from_slice(&b),
            Err(CryptoError::BadPublicKey)
        );
    }

    #[test]
    fn small_order_x25519_parts_are_refused() {
        let (mut rng, sk) = pair(6);
        let good = sk.public_key().as_bytes().to_vec();
        let one = {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        };
        for bad in [[0u8; 32], one] {
            let mut b = good.clone();
            b[ML_KEM_PK_LEN..].copy_from_slice(&bad);
            let pk = XWingPublicKey::from_slice(&b).unwrap();
            assert_eq!(
                seal(&mut rng, &pk, b"", b"", b"x"),
                Err(CryptoError::NonContributory)
            );
            assert_eq!(
                seal_derived(&pk, b"", b"", b"x", &[1; 32]),
                Err(CryptoError::NonContributory)
            );
            // An `enc` whose X25519 part has small order is refused too.
            let mut sealed = seal(&mut rng, sk.public_key(), b"", b"", b"x").unwrap();
            sealed.enc[ML_KEM_CT_LEN..].copy_from_slice(&bad);
            assert_eq!(
                open(&sk, &sealed, b"", b""),
                Err(CryptoError::NonContributory)
            );
        }
    }

    #[test]
    fn suite1_material_is_refused() {
        let mut rng = SeededRng::from_u64(7);
        let s1 = crate::kem::KemSecretKey::generate(&mut rng);
        // A suite-1 public key is not an X-Wing key.
        assert_eq!(
            XWingPublicKey::from_slice(s1.public_key().as_bytes()),
            Err(CryptoError::BadPublicKey)
        );
        // A suite-1 Seal does not open as suite 2, nor the reverse.
        let (_, sk) = pair(8);
        let s1_sealed = crate::hpke::seal(&mut rng, &s1.public_key(), b"", b"", b"x").unwrap();
        assert_eq!(
            open(&sk, &s1_sealed, b"", b""),
            Err(CryptoError::DecryptFailed)
        );
        let s2_sealed = seal(&mut rng, sk.public_key(), b"", b"", b"x").unwrap();
        assert_eq!(
            crate::hpke::open(&s1, &s2_sealed, b"", b""),
            Err(CryptoError::DecryptFailed)
        );
    }
}
