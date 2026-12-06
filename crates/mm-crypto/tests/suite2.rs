//! Suite 2 (HPKE with the X-Wing KEM) against published vectors and an
//! independent implementation:
//!
//! - `vectors/xwing-spec.txt`: the X-Wing specification's KEM vectors (key
//!   generation from a seed, encapsulation from `eseed`, decapsulation);
//! - `vectors/hpke-pq-xwing.txt`: the draft-ietf-hpke-pq vectors for KEM
//!   0x647a, one of them with exactly suite 2's KDF and AEAD (DeriveKeyPair,
//!   Encap, key schedule and ten encryptions);
//! - the `hpke` crate's X-Wing, sealing and opening in both directions (with
//!   the `suite2-xcheck` feature);
//! - `vectors/suite2.txt`: this crate's derived-ephemeral Seal, and one
//!   wrap and one grant of the mail pipeline, pinned.
//!
//! Built only with the `suite2` feature:
//! `cargo test -p mm-crypto --features suite2-xcheck --test suite2`.

#![cfg(feature = "suite2")]

use std::collections::BTreeMap;

use mm_core::ids::{self, KeyAlg, sha256};
use mm_core::types::Sealed;
#[cfg(feature = "suite2-xcheck")]
use mm_crypto::SecureRng;
use mm_crypto::suite::suite2::{
    self, ENC_LEN, ESEED_LEN, PK_LEN, XWingPublicKey as PublicKey, XWingSecretKey as SecretKey,
};
use mm_crypto::{CryptoError, SeededRng, Suite};

/// Parses a `name = hex` file; `#` starts a comment line.
fn load(text: &str) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once(" = ").expect("name = hex");
        let bytes = hex::decode(value).unwrap_or_else(|_| panic!("{name} is not hex"));
        assert!(out.insert(name.to_owned(), bytes).is_none(), "{name} twice");
    }
    out
}

fn get<'a>(v: &'a BTreeMap<String, Vec<u8>>, name: &str) -> &'a [u8] {
    v.get(name).unwrap_or_else(|| panic!("missing {name}"))
}

/// The indices `i` of the `i.<field>` names in a vector file.
fn count(v: &BTreeMap<String, Vec<u8>>, field: &str) -> usize {
    let n = v
        .keys()
        .filter(|k| k.ends_with(&format!(".{field}")))
        .count();
    for i in 0..n {
        assert!(
            v.contains_key(&format!("{i}.{field}")),
            "vectors are numbered from 0"
        );
    }
    n
}

fn arr<const N: usize>(v: &BTreeMap<String, Vec<u8>>, name: &str) -> [u8; N] {
    get(v, name)
        .try_into()
        .unwrap_or_else(|_| panic!("{name} length"))
}

const XWING_SPEC: &str = include_str!("vectors/xwing-spec.txt");
const HPKE_PQ: &str = include_str!("vectors/hpke-pq-xwing.txt");
const PINNED: &str = include_str!("vectors/suite2.txt");

/// The X-Wing specification's vectors: the key of each seed, the
/// ciphertext and shared secret of each `eseed`, and decapsulation. The
/// shared secret is checked through HPKE: a Seal with the vector's `eseed`
/// opens under the vector's key, and its `enc` is the vector's ciphertext.
#[test]
fn xwing_spec_vectors() {
    let v = load(XWING_SPEC);
    let n = count(&v, "seed");
    assert_eq!(n, 3, "the specification publishes three vectors");
    assert_eq!(v.len(), 5 * n, "every value is checked");
    for i in 0..n {
        let sk = SecretKey::from_bytes(arr(&v, &format!("{i}.seed")));
        let pk = sk.public_key();
        assert_eq!(
            pk.as_bytes().as_slice(),
            get(&v, &format!("{i}.pk")),
            "pk {i}"
        );
        assert_eq!(
            PublicKey::from_slice(get(&v, &format!("{i}.pk"))).unwrap(),
            *pk
        );

        let eseed: [u8; ESEED_LEN] = arr(&v, &format!("{i}.eseed"));
        let (enc, mut sender) = suite2::setup_sender_derand(pk, b"", &eseed).unwrap();
        assert_eq!(enc.as_slice(), get(&v, &format!("{i}.ct")), "ct {i}");
        let mut receiver = suite2::setup_receiver(&sk, &enc, b"").unwrap();
        assert_eq!(sender.key(), receiver.key());
        assert_eq!(sender.exporter_secret(), receiver.exporter_secret());
        let ct = sender.seal(b"aad", b"x-wing").unwrap();
        assert_eq!(receiver.open(b"aad", &ct).unwrap().as_slice(), b"x-wing");

        // The shared secret itself: the key schedule run on the vector's
        // `ss` gives the same context as the one from Encap and Decap.
        let ss: [u8; 32] = arr(&v, &format!("{i}.ss"));
        let from_ss = hpke_key_schedule_suite2(&ss, b"");
        assert_eq!(&from_ss.0, sender.key(), "ss {i}");
        assert_eq!(&from_ss.1, sender.base_nonce(), "ss {i}");
    }
}

/// The draft-ietf-hpke-pq vectors for KEM 0x647a.
#[test]
fn hpke_pq_vectors() {
    let v = load(HPKE_PQ);
    let vectors = count(&v, "ikmR");
    assert_eq!(vectors, 2, "two vectors for KEM 0x647a in base mode");
    let mut checked = 0;
    for n in 0..vectors {
        let f = |k: &str| format!("{n}.{k}");
        let sk = suite2::derive_keypair(get(&v, &f("ikmR")));
        assert_eq!(sk.to_bytes().as_slice(), get(&v, &f("skRm")), "skRm {n}");
        assert_eq!(
            sk.public_key().as_bytes().as_slice(),
            get(&v, &f("pkRm")),
            "pkRm {n}"
        );
        let pk = PublicKey::from_slice(get(&v, &f("pkRm"))).unwrap();

        let eseed: [u8; ESEED_LEN] = arr(&v, &f("ikmE"));
        let info = get(&v, &f("info"));
        let (enc, mut sender) = suite2::setup_sender_derand(&pk, info, &eseed).unwrap();
        assert_eq!(enc.as_slice(), get(&v, &f("enc")), "enc {n}");
        let ss: [u8; 32] = arr(&v, &f("shared_secret"));

        if get(&v, &f("kdf_id")) != [0x00, 0x01] || get(&v, &f("aead_id")) != [0x00, 0x03] {
            // Another KDF: only the KEM values apply to suite 2. The shared
            // secret is checked through our key schedule on both sides.
            let receiver = suite2::setup_receiver(&sk, &enc, info).unwrap();
            let (key, nonce) = hpke_key_schedule_suite2(&ss, info);
            assert_eq!(&key, sender.key());
            assert_eq!(&key, receiver.key());
            assert_eq!(&nonce, receiver.base_nonce());
            checked += 1;
            continue;
        }

        // Suite 2 exactly.
        assert_eq!(sender.key().as_slice(), get(&v, &f("key")), "key {n}");
        assert_eq!(sender.base_nonce().as_slice(), get(&v, &f("base_nonce")));
        assert_eq!(
            sender.exporter_secret().as_slice(),
            get(&v, &f("exporter_secret"))
        );
        assert_eq!(
            hpke_key_schedule_suite2(&ss, info).0,
            *sender.key(),
            "shared_secret {n}"
        );
        let mut receiver = suite2::setup_receiver(&sk, &enc, info).unwrap();
        assert_eq!(receiver.key(), sender.key());

        let base: [u8; 12] = arr(&v, &f("base_nonce"));
        let mut next = 0u64;
        for j in 0.. {
            let Some(nonce) = v.get(&f(&format!("enc{j}.nonce"))) else {
                assert_eq!(j, 10, "ten encryptions");
                break;
            };
            // The sequence number is the nonce XOR the base nonce.
            let mut seq = [0u8; 8];
            for (k, s) in seq.iter_mut().enumerate() {
                *s = nonce[4 + k] ^ base[4 + k];
            }
            assert!(nonce[..4] == base[..4]);
            let seq = u64::from_be_bytes(seq);
            assert!(
                (next..1024).contains(&seq),
                "sequence numbers rise and stay small"
            );
            while next < seq {
                let skip = sender.seal(b"", b"").unwrap();
                receiver.open(b"", &skip).unwrap();
                next += 1;
            }
            let aad = get(&v, &f(&format!("enc{j}.aad")));
            let pt = get(&v, &f(&format!("enc{j}.pt")));
            let ct = sender.seal(aad, pt).unwrap();
            assert_eq!(
                ct.as_slice(),
                get(&v, &f(&format!("enc{j}.ct"))),
                "{n} enc {j}"
            );
            assert_eq!(receiver.open(aad, &ct).unwrap().as_slice(), pt);
            next += 1;
        }

        // The single-shot form is sequence 0.
        let sealed = suite2::seal_derand(
            &pk,
            info,
            get(&v, &f("enc0.aad")),
            get(&v, &f("enc0.pt")),
            &eseed,
        )
        .unwrap();
        assert_eq!(sealed.ct.as_slice(), get(&v, &f("enc0.ct")));
        assert_eq!(
            suite2::open(&sk, &sealed, info, get(&v, &f("enc0.aad")))
                .unwrap()
                .as_slice(),
            get(&v, &f("enc0.pt"))
        );
        checked += 1;
    }
    assert_eq!(checked, vectors);
}

/// RFC 9180's base-mode key schedule for suite 2, written out here apart
/// from the crate's own (HMAC and HKDF by hand over SHA-256): returns
/// (key, base_nonce).
fn hpke_key_schedule_suite2(shared: &[u8; 32], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    use hmac_sha256::{expand, extract};
    let sid: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";
    let lx = |salt: &[u8], label: &[u8], ikm: &[u8]| {
        extract(salt, &[b"HPKE-v1".as_slice(), sid, label, ikm].concat())
    };
    let le = |prk: &[u8; 32], label: &[u8], ctx: &[u8], len: u16| {
        expand(
            prk,
            &[&len.to_be_bytes(), b"HPKE-v1".as_slice(), sid, label, ctx].concat(),
            len,
        )
    };
    let psk_id_hash = lx(b"", b"psk_id_hash", b"");
    let info_hash = lx(b"", b"info_hash", info);
    let ctx = [&[0u8][..], &psk_id_hash, &info_hash].concat();
    let secret = lx(shared, b"secret", b"");
    let key = le(&secret, b"key", &ctx, 32);
    let nonce = le(&secret, b"base_nonce", &ctx, 12);
    (key.try_into().unwrap(), nonce.try_into().unwrap())
}

/// HMAC-SHA256 and HKDF (RFC 2104, RFC 5869) over `sha256` alone, so the key
/// schedule check above does not share the crate's KDF code.
mod hmac_sha256 {
    use super::sha256;

    fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&sha256(&[key]));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let inner = sha256(&[&ipad, msg]);
        sha256(&[&opad, &inner])
    }

    pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
        hmac(salt, ikm)
    }

    pub fn expand(prk: &[u8; 32], info: &[u8], len: u16) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < usize::from(len) {
            t = hmac(prk, &[&t[..], info, &[i]].concat()).to_vec();
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(usize::from(len));
        out
    }
}

/// Our Seal opens with the `hpke` crate's X-Wing, and its Seal opens with
/// ours; both derive the same key pair from the same `ikm`.
#[cfg(feature = "suite2-xcheck")]
#[test]
fn interoperates_with_the_hpke_crate() {
    use hpke::aead::ChaCha20Poly1305 as A;
    use hpke::kdf::HkdfSha256 as K;
    use hpke::kem::XWingRejectNonContrib as M;
    use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};

    let mut rng = SeededRng::from_u64(0x647a);
    for round in 0..8u8 {
        let ikm_r: [u8; 32] = rng.bytes();
        let (their_sk, their_pk) = M::derive_keypair(&ikm_r);
        let ours = suite2::derive_keypair(&ikm_r);
        assert_eq!(
            their_pk.to_bytes().as_slice(),
            ours.public_key().as_bytes().as_slice()
        );
        assert_eq!(their_sk.to_bytes().as_slice(), ours.to_bytes().as_slice());

        let info = [round; 9];
        let pt = vec![round; usize::from(round) * 37];
        let ikm_e: [u8; 32] = rng.bytes();
        let mine = suite2::seal_derived(ours.public_key(), &info, b"aad", &pt, &ikm_e).unwrap();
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
            suite2::open(&ours, &sealed, &info, b"aad")
                .unwrap()
                .as_slice(),
            pt.as_slice()
        );
    }
}

/// Adapts the test RNG to the `rand_core` traits the `hpke` crate uses.
#[cfg(feature = "suite2-xcheck")]
struct HpkeRng(SeededRng);

#[cfg(feature = "suite2-xcheck")]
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

#[cfg(feature = "suite2-xcheck")]
impl hpke::rand_core::TryCryptoRng for HpkeRng {}

/// The derived-ephemeral Seal, pinned: `eseed` from `ikmE`, then the Seal
/// to the first specification key, with a §4.3 wrap `info`. The `eseed`
/// and `DeriveKeyPair` derivations were recomputed outside this crate
/// (Python `hashlib.shake_256`) before they were pinned.
#[test]
fn pinned_derived_seal() {
    let v = load(PINNED);
    let spec = load(XWING_SPEC);
    let sk = SecretKey::from_bytes(arr(&spec, "0.seed"));
    let ikm_e = get(&v, "derived.ikm_e");
    assert_eq!(
        suite2::derive_eseed(ikm_e).as_slice(),
        get(&v, "derived.eseed")
    );
    let info = get(&v, "derived.info");
    let pt = get(&v, "derived.pt");
    let sealed = suite2::seal_derived(sk.public_key(), info, b"", pt, ikm_e).unwrap();
    assert_eq!(
        sha256(&[&sealed.enc]).as_slice(),
        get(&v, "derived.enc.sha256")
    );
    assert_eq!(sealed.ct.as_slice(), get(&v, "derived.ct"));
    assert_eq!(
        suite2::open(&sk, &sealed, info, b"").unwrap().as_slice(),
        pt
    );

    let dk = suite2::derive_keypair(get(&v, "derive_keypair.ikm"));
    assert_eq!(dk.to_bytes().as_slice(), get(&v, "derive_keypair.sk"));
    assert_eq!(
        dk.public_key().kid().0.as_slice(),
        get(&v, "derive_keypair.kid")
    );
}

/// One certified suite-2 wrap and one K2 grant through the pipeline's own
/// functions, pinned (§11.3 step 5, with its open item fixed for suite 2):
/// `rs` binds the home node, the K1 Seal and the grant are derived Seals
/// with `eseed`, and the commitments are suite 1's. The values were
/// recomputed outside this crate, the wrap and the grant opened there,
/// before they were pinned (see the file).
#[test]
fn pinned_pipeline() {
    use mm_core::MessageId;
    use mm_core::ids::{Kid, MailboxId, MeshId};
    use mm_core::types::Which;
    use mm_crypto::{grant, kdf, wrap};

    let v = load(PINNED);
    let mesh = MeshId([0x4d; 32]);
    let mailbox = MailboxId([0x22; 16]);
    let msg = MessageId([0x33; 32]);
    let home = Kid([0x13; 32]);
    let rs = wrap::recipient_seed_in(Suite::Two, &[0x99; 32], &msg, &home, &mailbox);
    assert_eq!(rs.as_slice(), get(&v, "pipeline.rs"));
    // Suite 1 keeps its seed, which binds the mailbox alone.
    assert_eq!(
        *wrap::recipient_seed_in(Suite::One, &[0x99; 32], &msg, &home, &mailbox),
        *wrap::recipient_seed(&[0x99; 32], &msg, &mailbox)
    );
    assert_ne!(
        *wrap::recipient_seed_in(Suite::Two, &[0x99; 32], &msg, &Kid([0x14; 32]), &mailbox),
        *rs
    );
    let keys = wrap::RecipientKeys::derive(&rs, true);
    assert_eq!(keys.k1.as_slice(), get(&v, "pipeline.k1"));
    assert_eq!(keys.k2.as_slice(), get(&v, "pipeline.k2"));
    assert_eq!(keys.k3.as_deref().unwrap(), get(&v, "pipeline.k3"));
    let ikm_e = kdf::expand::<32>(&rs, &[b"MM1-RS-EPH"]);
    assert_eq!(ikm_e.as_slice(), get(&v, "pipeline.ikm_e"));
    assert_eq!(
        suite2::derive_eseed(ikm_e.as_slice()).as_slice(),
        get(&v, "pipeline.eseed")
    );
    let mek = SecretKey::from_bytes([0x77; 32]);
    assert_eq!(
        mek.public_key().kid().0.as_slice(),
        get(&v, "pipeline.mek.kid")
    );
    let w = wrap::seal_wrap(
        &rs,
        true,
        &[0x88; 32],
        &mesh,
        &mailbox,
        &msg,
        mek.public_key(),
    )
    .unwrap();
    assert_eq!(
        sha256(&[&w.enc1]).as_slice(),
        get(&v, "pipeline.enc1.sha256")
    );
    assert_eq!(w.ct1.as_slice(), get(&v, "pipeline.ct1"));
    assert_eq!(w.kw.as_slice(), get(&v, "pipeline.kw"));
    assert_eq!(w.h2().as_slice(), get(&v, "pipeline.h2"));
    assert_eq!(w.h3().unwrap().as_slice(), get(&v, "pipeline.h3"));
    assert_eq!(w.wrap_hash().as_slice(), get(&v, "pipeline.wrap_hash"));
    assert_eq!(
        *wrap::open_k1(&mek, &mesh, &mailbox, &msg, &w.enc1, &w.ct1).unwrap(),
        *keys.k1
    );

    let dev = SecretKey::from_bytes([0xaa; 32]);
    let dev_kid = Kid([0x55; 32]);
    let (k, gnonce) = ([0x02; 32], [0xbb; 16]);
    let ikm_g = grant::grant_ikm(&k, &gnonce, &dev_kid, &msg, Which::K2);
    assert_eq!(ikm_g.as_slice(), get(&v, "grant.2.ikm"));
    assert_eq!(
        suite2::derive_eseed(ikm_g.as_slice()).as_slice(),
        get(&v, "grant.2.eseed")
    );
    let g = grant::seal_grant(
        &k,
        &gnonce,
        Which::K2,
        &dev_kid,
        dev.public_key(),
        &mesh,
        &msg,
    )
    .unwrap();
    assert_eq!(sha256(&[&g.enc]).as_slice(), get(&v, "grant.2.enc.sha256"));
    assert_eq!(g.ct.as_slice(), get(&v, "grant.2.ct"));
    assert_eq!(
        grant::grant_hash(&g).as_slice(),
        get(&v, "grant.2.grant_hash")
    );
    let (opened, nonce) = grant::open_grant(&dev, &g, &mesh, &dev_kid, &msg, Which::K2).unwrap();
    assert_eq!((*opened, nonce), (k, gnonce));
}

/// Refusals at the suite boundary: wrong sizes, wrong suite codes and keys,
/// and a tampered `enc`.
#[test]
fn refusals() {
    let mut rng = SeededRng::from_u64(2);
    let sk = SecretKey::generate(&mut rng);
    let pk = sk.public_key();

    // Suite codes.
    assert_eq!(Suite::from_code(2), Ok(Suite::Two));
    assert_eq!(Suite::from_code(0), Err(CryptoError::SuiteUnsupported(0)));
    assert_eq!(Suite::from_code(3), Err(CryptoError::SuiteUnsupported(3)));
    assert_eq!(Suite::Two.kem_pk_len(), PK_LEN);
    assert_eq!(Suite::Two.enc_len(), ENC_LEN);
    assert_eq!(mm_crypto::suite::enc_len_of(2), Some(ENC_LEN));
    assert_eq!(KeyAlg::of_kem_suite(2), Some(KeyAlg::XWing));
    assert_eq!(pk.kid(), ids::kid(KeyAlg::XWing, pk.as_bytes()));
    assert_ne!(pk.kid(), ids::kid(KeyAlg::X25519, pk.as_bytes()));

    // Public keys of the wrong size.
    for len in [0, 32, 1184, PK_LEN - 1, PK_LEN + 1, 2 * PK_LEN] {
        let mut b = pk.as_bytes().to_vec();
        b.resize(len, 7);
        assert_eq!(
            PublicKey::from_slice(&b),
            Err(CryptoError::BadPublicKey),
            "{len}"
        );
    }

    let sealed = suite2::seal(&mut rng, pk, b"MM1-WRAP1", b"", &[9; 32]).unwrap();
    assert_eq!(sealed.enc.len(), ENC_LEN);
    // `enc` of the wrong size, including a suite-1 length.
    for len in [0, 32, ENC_LEN - 1, ENC_LEN + 1] {
        let bad = Sealed {
            enc: sealed.enc.iter().copied().cycle().take(len).collect(),
            ct: sealed.ct.clone(),
        };
        assert_eq!(
            suite2::open(&sk, &bad, b"MM1-WRAP1", b""),
            Err(CryptoError::DecryptFailed),
            "{len}"
        );
    }
    // Every 97th byte of `enc` flipped, across both parts.
    for at in (0..ENC_LEN).step_by(97).chain([ENC_LEN - 1]) {
        let mut bad = sealed.clone();
        bad.enc[at] ^= 1;
        assert_eq!(
            suite2::open(&sk, &bad, b"MM1-WRAP1", b""),
            Err(CryptoError::DecryptFailed),
            "enc byte {at}"
        );
    }
    // A truncated or extended `ct`.
    for len in [0, 15, 16, sealed.ct.len() - 1, sealed.ct.len() + 1] {
        let mut bad = sealed.clone();
        bad.ct.resize(len, 0);
        assert_eq!(
            suite2::open(&sk, &bad, b"MM1-WRAP1", b""),
            Err(CryptoError::DecryptFailed)
        );
    }
    // The intact Seal still opens.
    assert_eq!(
        suite2::open(&sk, &sealed, b"MM1-WRAP1", b"")
            .unwrap()
            .as_slice(),
        &[9; 32]
    );
}
