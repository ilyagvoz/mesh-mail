//! HPKE base mode (RFC 9180) for suite 1: DHKEM(X25519, HKDF-SHA256),
//! HKDF-SHA256 and ChaCha20-Poly1305 (KEM 0x0020, KDF 0x0001, AEAD 0x0003).
//!
//! The design needs an HPKE Seal whose ephemeral key pair is
//! `DeriveKeyPair(ikmE)` for a given `ikmE` (§11.3 wraps, §11.4 grants), so
//! that whoever later holds the derivation secret can recompute the
//! ciphertext byte for byte. The `hpke` crate (0.15.2) keeps its
//! supplied-ephemeral entry points behind its own test configuration, so,
//! as §4.5 provides, this module implements the suite itself over
//! `x25519-dalek`, `hkdf` and `chacha20poly1305`. It is checked against the
//! RFC 9180 test vectors (A.2.1) and against the `hpke` crate in both
//! directions; see the tests.
//!
//! Every Seal here is single-shot (sequence number 0), as the design uses
//! it; the [`Context`] type exposes further sequence numbers only so the
//! full RFC vectors can be checked.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use mm_core::types::Sealed;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::kdf;
use crate::kem::{KemPublicKey, KemSecretKey};
use crate::rng::SecureRng;

pub const KEM_ID: u16 = 0x0020;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0003;

/// Length of the encapsulated key.
pub const N_ENC: usize = 32;
/// Length of the AEAD tag.
pub const N_TAG: usize = 16;

const KEM_SUITE_ID: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE_ID: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
const MODE_BASE: u8 = 0x00;

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    kdf::extract(salt, &[b"HPKE-v1", suite_id, label, ikm])
}

fn labeled_expand<const L: usize>(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; L]> {
    // HKDF-SHA256 yields at most 255 × 32 bytes, so `L` always fits the
    // two-byte length; a larger `L` fails to compile.
    const { assert!(L <= 255 * 32, "HKDF-SHA256 output is at most 8160 bytes") };
    let len = (L as u16).to_be_bytes();
    kdf::expand(prk, &[&len, b"HPKE-v1", suite_id, label, info])
}

/// `DeriveKeyPair(ikm)` for DHKEM(X25519, HKDF-SHA256) (RFC 9180 §7.1.3).
pub fn derive_keypair(ikm: &[u8]) -> KemSecretKey {
    let dkp_prk = labeled_extract(KEM_SUITE_ID, b"", b"dkp_prk", ikm);
    let sk = labeled_expand::<32>(KEM_SUITE_ID, &dkp_prk, b"sk", b"");
    KemSecretKey::from_bytes(*sk)
}

fn extract_and_expand(dh: &[u8; 32], kem_context: &[u8]) -> Zeroizing<[u8; 32]> {
    let eae_prk = labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh);
    labeled_expand::<32>(KEM_SUITE_ID, &eae_prk, b"shared_secret", kem_context)
}

/// `Encap(pkR)` with the ephemeral secret `sk_e`.
fn encap(
    pk_r: &KemPublicKey,
    sk_e: &KemSecretKey,
) -> Result<(Zeroizing<[u8; 32]>, [u8; N_ENC]), CryptoError> {
    let dh = sk_e.dh(pk_r)?;
    let enc = sk_e.public_key().0;
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(&enc);
    kem_context[32..].copy_from_slice(&pk_r.0);
    Ok((extract_and_expand(&dh, &kem_context), enc))
}

/// `Decap(enc, skR)`.
fn decap(enc: &[u8], sk_r: &KemSecretKey) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let pk_e = KemPublicKey::from_slice(enc).map_err(|_| CryptoError::DecryptFailed)?;
    let dh = sk_r.dh(&pk_e)?;
    let mut kem_context = [0u8; 64];
    kem_context[..32].copy_from_slice(&pk_e.0);
    kem_context[32..].copy_from_slice(&sk_r.public_key().0);
    Ok(extract_and_expand(&dh, &kem_context))
}

/// An HPKE encryption context (RFC 9180 §5.2), base mode.
pub struct Context {
    key: Zeroizing<[u8; 32]>,
    base_nonce: Zeroizing<[u8; 12]>,
    exporter_secret: Zeroizing<[u8; 32]>,
    seq: u64,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context").field("seq", &self.seq).finish()
    }
}

impl Context {
    fn key_schedule(shared_secret: &[u8; 32], info: &[u8]) -> Self {
        Self::key_schedule_for(HPKE_SUITE_ID, shared_secret, info)
    }

    /// The base-mode key schedule (RFC 9180 §5.1) of the HPKE suite
    /// `hpke_suite_id` ("HPKE" ‖ kem_id ‖ kdf_id ‖ aead_id), whose KDF is
    /// HKDF-SHA256 and whose AEAD is ChaCha20-Poly1305. Suite 1 and suite 2
    /// differ only in the KEM id here.
    pub(crate) fn key_schedule_for(
        hpke_suite_id: &[u8],
        shared_secret: &[u8; 32],
        info: &[u8],
    ) -> Self {
        let psk_id_hash = labeled_extract(hpke_suite_id, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(hpke_suite_id, b"", b"info_hash", info);
        let mut ks_context = [0u8; 65];
        ks_context[0] = MODE_BASE;
        ks_context[1..33].copy_from_slice(psk_id_hash.as_ref());
        ks_context[33..].copy_from_slice(info_hash.as_ref());
        // secret = LabeledExtract(shared_secret, "secret", psk = "")
        let secret = labeled_extract(hpke_suite_id, shared_secret, b"secret", b"");
        let key = labeled_expand::<32>(hpke_suite_id, &secret, b"key", &ks_context);
        let base_nonce = labeled_expand::<12>(hpke_suite_id, &secret, b"base_nonce", &ks_context);
        let exporter_secret = labeled_expand::<32>(hpke_suite_id, &secret, b"exp", &ks_context);
        Self {
            key,
            base_nonce,
            exporter_secret,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = *self.base_nonce;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        nonce
    }

    /// The AEAD key (RFC 9180 `key`).
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The base nonce (RFC 9180 `base_nonce`).
    pub fn base_nonce(&self) -> &[u8; 12] {
        &self.base_nonce
    }

    pub fn exporter_secret(&self) -> &[u8; 32] {
        &self.exporter_secret
    }

    /// Seals with the next sequence number.
    pub fn seal(&mut self, aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let ct = aead_seal(&self.key, &self.nonce(), aad, pt)?;
        self.seq += 1;
        Ok(ct)
    }

    /// Opens with the next sequence number.
    pub fn open(&mut self, aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let pt = aead_open(&self.key, &self.nonce(), aad, ct)?;
        self.seq += 1;
        Ok(pt)
    }
}

/// ChaCha20-Poly1305 encryption.
pub(crate) fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&Nonce::from(*nonce), Payload { msg: pt, aad })
        .map_err(|_| CryptoError::TooLarge("AEAD plaintext"))
}

/// ChaCha20-Poly1305 decryption.
pub(crate) fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(*nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DecryptFailed)
}

/// `SetupBaseS` with the ephemeral key pair `DeriveKeyPair(ikm_e)`.
pub fn setup_sender_derived(
    pk_r: &KemPublicKey,
    info: &[u8],
    ikm_e: &[u8],
) -> Result<([u8; N_ENC], Context), CryptoError> {
    let sk_e = derive_keypair(ikm_e);
    let (shared, enc) = encap(pk_r, &sk_e)?;
    Ok((enc, Context::key_schedule(&shared, info)))
}

/// `SetupBaseR`.
pub fn setup_receiver(
    sk_r: &KemSecretKey,
    enc: &[u8],
    info: &[u8],
) -> Result<Context, CryptoError> {
    let shared = decap(enc, sk_r)?;
    Ok(Context::key_schedule(&shared, info))
}

/// Single-shot Seal whose ephemeral key pair is `DeriveKeyPair(ikm_e)`.
/// Anyone who knows `ikm_e`, the recipient's public key and the inputs can
/// recompute the result exactly. `ikm_e` must be secret, uniformly random
/// and used for one Seal only.
pub fn seal_derived(
    pk_r: &KemPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
    ikm_e: &[u8],
) -> Result<Sealed, CryptoError> {
    let (enc, mut ctx) = setup_sender_derived(pk_r, info, ikm_e)?;
    Ok(Sealed {
        enc: enc.to_vec(),
        ct: ctx.seal(aad, pt)?,
    })
}

/// Single-shot Seal with a fresh random ephemeral key.
pub fn seal(
    rng: &mut impl SecureRng,
    pk_r: &KemPublicKey,
    info: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Result<Sealed, CryptoError> {
    let ikm_e = Zeroizing::new(rng.bytes::<32>());
    seal_derived(pk_r, info, aad, pt, ikm_e.as_ref())
}

/// Single-shot Open.
pub fn open(
    sk_r: &KemSecretKey,
    sealed: &Sealed,
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if sealed.enc.len() != N_ENC {
        return Err(CryptoError::DecryptFailed);
    }
    setup_receiver(sk_r, &sealed.enc, info)?.open(aad, &sealed.ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn h32(s: &str) -> [u8; 32] {
        h(s).try_into().unwrap()
    }

    // RFC 9180 Appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
    // ChaCha20Poly1305, base mode (as published in the RFC and in Go's
    // crypto/internal/hpke/testdata/rfc9180-vectors.json).
    const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
    const IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
    const PK_EM: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
    const SK_EM: &str = "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600";
    const IKM_R: &str = "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df";
    const PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
    const SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
    const SHARED: &str = "0bbe78490412b4bbea4812666f7916932b828bba79942424abb65244930d69a7";
    const KEY: &str = "ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91";
    const BASE_NONCE: &str = "5c4d98150661b848853b547f";
    const EXPORTER: &str = "a3b010d4994890e2c6968a36f64470d3c824c8f5029942feb11e7a74b2921922";
    const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
    const ENCRYPTIONS: &[(u64, &str, &str)] = &[
        (
            0,
            "436f756e742d30",
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
        ),
        (
            1,
            "436f756e742d31",
            "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
        ),
        (
            2,
            "436f756e742d32",
            "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b",
        ),
        (
            4,
            "436f756e742d34",
            "63357a2aa291f5a4e5f27db6baa2af8cf77427c7c1a909e0b37214dd47db122bb153495ff0b02e9e54a50dbe16",
        ),
        (
            255,
            "436f756e742d323535",
            "18ab939d63ddec9f6ac2b60d61d36a7375d2070c9b683861110757062c52b8880a5f6b3936da9cd6c23ef2a95c",
        ),
        (
            256,
            "436f756e742d323536",
            "7a4a13e9ef23978e2c520fd4d2e757514ae160cd0cd05e556ef692370ca53076214c0c40d4c728d6ed9e727a5b",
        ),
    ];

    #[test]
    fn rfc9180_derive_keypair() {
        let e = derive_keypair(&h(IKM_E));
        assert_eq!(hex::encode(e.to_bytes().as_ref()), SK_EM);
        assert_eq!(hex::encode(e.public_key().0), PK_EM);
        let r = derive_keypair(&h(IKM_R));
        assert_eq!(hex::encode(r.to_bytes().as_ref()), SK_RM);
        assert_eq!(hex::encode(r.public_key().0), PK_RM);
    }

    #[test]
    fn rfc9180_encap_and_key_schedule() {
        let pk_r = KemPublicKey(h32(PK_RM));
        let (shared, enc) = encap(&pk_r, &derive_keypair(&h(IKM_E))).unwrap();
        assert_eq!(hex::encode(enc), PK_EM);
        assert_eq!(hex::encode(shared.as_ref()), SHARED);
        let ctx = Context::key_schedule(&shared, &h(INFO));
        assert_eq!(hex::encode(ctx.key()), KEY);
        assert_eq!(hex::encode(ctx.base_nonce()), BASE_NONCE);
        assert_eq!(hex::encode(ctx.exporter_secret()), EXPORTER);
        let sk_r = KemSecretKey::from_bytes(h32(SK_RM));
        assert_eq!(hex::encode(decap(&enc, &sk_r).unwrap().as_ref()), SHARED);
    }

    #[test]
    fn rfc9180_encryptions() {
        let pk_r = KemPublicKey(h32(PK_RM));
        let sk_r = KemSecretKey::from_bytes(h32(SK_RM));
        let (enc, mut sender) = setup_sender_derived(&pk_r, &h(INFO), &h(IKM_E)).unwrap();
        let mut receiver = setup_receiver(&sk_r, &enc, &h(INFO)).unwrap();
        let mut next = 0u64;
        for (seq, aad, ct) in ENCRYPTIONS {
            // Skipped sequence numbers: both sides step together.
            while next < *seq {
                let skip = sender.seal(b"", b"").unwrap();
                receiver.open(b"", &skip).unwrap();
                next += 1;
            }
            let got = sender.seal(&h(aad), &h(PT)).unwrap();
            assert_eq!(hex::encode(&got), *ct, "sequence {seq}");
            assert_eq!(
                receiver.open(&h(aad), &got).unwrap().as_slice(),
                h(PT).as_slice()
            );
            next += 1;
        }
        // The single-shot form is sequence 0.
        let sealed =
            seal_derived(&pk_r, &h(INFO), &h(ENCRYPTIONS[0].1), &h(PT), &h(IKM_E)).unwrap();
        assert_eq!(hex::encode(&sealed.enc), PK_EM);
        assert_eq!(hex::encode(&sealed.ct), ENCRYPTIONS[0].2);
    }

    #[test]
    fn single_shot_round_trip_and_failures() {
        let mut rng = SeededRng::from_u64(9);
        let sk = KemSecretKey::generate(&mut rng);
        let pk = sk.public_key();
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
        let other = KemSecretKey::generate(&mut rng);
        assert_eq!(
            open(&other, &sealed, b"info", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
        let mut tampered = sealed.clone();
        tampered.ct[0] ^= 1;
        assert_eq!(
            open(&sk, &tampered, b"info", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
        let mut bad_enc = sealed.clone();
        bad_enc.enc.pop();
        assert_eq!(
            open(&sk, &bad_enc, b"info", b"aad"),
            Err(CryptoError::DecryptFailed)
        );
    }

    #[test]
    fn small_order_public_keys_are_refused() {
        let sk = KemSecretKey::from_bytes([5; 32]);
        // The all-zero point and the point of order 8 with u = 1.
        for bad in [[0u8; 32], {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        }] {
            let pk = KemPublicKey(bad);
            assert_eq!(
                seal_derived(&pk, b"", b"", b"x", &[1; 32]),
                Err(CryptoError::NonContributory)
            );
            let sealed = Sealed {
                enc: bad.to_vec(),
                ct: vec![0; 17],
            };
            assert_eq!(
                open(&sk, &sealed, b"", b""),
                Err(CryptoError::NonContributory)
            );
        }
    }

    /// Our Seal opens with the independent `hpke` crate, and its Seal opens
    /// with ours.
    #[test]
    fn interoperates_with_the_hpke_crate() {
        use hpke::aead::ChaCha20Poly1305 as A;
        use hpke::kdf::HkdfSha256 as K;
        use hpke::kem::X25519HkdfSha256 as M;
        use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

        let mut rng = SeededRng::from_u64(42);
        for round in 0..16u8 {
            let ikm_r: [u8; 32] = rng.bytes();
            let (their_sk, their_pk) = M::derive_keypair(&ikm_r);
            let ours = derive_keypair(&ikm_r);
            assert_eq!(
                their_pk.to_bytes().as_slice(),
                ours.public_key().0.as_slice()
            );
            // The `hpke` crate stores the secret clamped; X25519 clamps on
            // use, so the keys are the same once clamped.
            let mut clamped = *ours.to_bytes();
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            assert_eq!(their_sk.to_bytes().as_slice(), clamped.as_slice());

            let info = [round; 7];
            let pt = vec![round; usize::from(round) * 13];
            let ikm_e: [u8; 32] = rng.bytes();
            let mine = seal_derived(&ours.public_key(), &info, b"aad", &pt, &ikm_e).unwrap();
            let enc = <M as hpke::Kem>::EncappedKey::from_bytes(&mine.enc).unwrap();
            let opened = hpke::single_shot_open::<A, K, M>(
                &OpModeR::Base,
                &their_sk,
                &enc,
                &info,
                &mine.ct,
                b"aad",
            )
            .unwrap();
            assert_eq!(opened, pt);

            let mut their_rng = HpkeRng(SeededRng::from_u64(u64::from(round)));
            let (their_enc, their_ct) = hpke::single_shot_seal_with_rng::<A, K, M>(
                &OpModeS::Base,
                &their_pk,
                &info,
                &pt,
                b"aad",
                &mut their_rng,
            )
            .unwrap();
            let sealed = Sealed {
                enc: their_enc.to_bytes().to_vec(),
                ct: their_ct,
            };
            assert_eq!(
                open(&ours, &sealed, &info, b"aad").unwrap().as_slice(),
                pt.as_slice()
            );
        }
    }

    /// Adapts the test RNG to the `rand_core` traits the `hpke` crate uses.
    struct HpkeRng(SeededRng);

    impl hpke::rand_core::TryRng for HpkeRng {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_le_bytes(self.0.bytes()))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_le_bytes(self.0.bytes()))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.0.fill(dst);
            Ok(())
        }
    }

    impl hpke::rand_core::TryCryptoRng for HpkeRng {}
}
