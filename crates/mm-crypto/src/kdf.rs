//! HKDF-SHA256 (RFC 5869), the only key derivation function in suite 1.

use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use zeroize::Zeroizing;

/// The longest HKDF-SHA256 output, 255 blocks of 32 bytes (RFC 5869 §2.3).
pub const MAX_OUTPUT: usize = 255 * 32;

/// `HKDF-SHA256(salt, ikm, info, L)`: extract then expand. `ikm` and `info`
/// are given in pieces that are concatenated.
pub fn hkdf<const L: usize>(salt: &[u8], ikm: &[&[u8]], info: &[&[u8]]) -> Zeroizing<[u8; L]> {
    const { assert!(L <= MAX_OUTPUT, "HKDF-SHA256 output is at most 8160 bytes") };
    let mut ext = HkdfExtract::<Sha256>::new(Some(salt));
    for part in ikm {
        ext.input_ikm(part);
    }
    let (_, hk) = ext.finalize();
    let mut okm = Zeroizing::new([0u8; L]);
    expand_with(&hk, info, okm.as_mut());
    okm
}

/// `HKDF-Expand(prk, info, L)` with a 32-byte pseudorandom key.
pub fn expand<const L: usize>(prk: &[u8; 32], info: &[&[u8]]) -> Zeroizing<[u8; L]> {
    const { assert!(L <= MAX_OUTPUT, "HKDF-SHA256 output is at most 8160 bytes") };
    // A 32-byte PRK is always long enough for SHA-256.
    let hk = match Hkdf::<Sha256>::from_prk(prk) {
        Ok(hk) => hk,
        Err(_) => unreachable!("a 32-byte PRK is valid for HKDF-SHA256"),
    };
    let mut okm = Zeroizing::new([0u8; L]);
    expand_with(&hk, info, okm.as_mut());
    okm
}

/// `HKDF-Extract(salt, ikm)` over concatenated pieces.
pub fn extract(salt: &[u8], ikm: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut ext = HkdfExtract::<Sha256>::new(Some(salt));
    for part in ikm {
        ext.input_ikm(part);
    }
    let (prk, _) = ext.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}

fn expand_with(hk: &Hkdf<Sha256>, info: &[&[u8]], okm: &mut [u8]) {
    // The callers' const assertions keep the length within 255 × 32 bytes.
    if hk.expand_multi_info(info, okm).is_err() {
        unreachable!("HKDF output length is checked at compile time");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = extract(&salt, &[&ikm]);
        assert_eq!(
            hex::encode(prk.as_ref()),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf::<42>(&salt, &[&ikm[..10], &ikm[10..]], &[&info[..3], &info[3..]]);
        assert_eq!(
            hex::encode(okm.as_ref()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        let okm2 = expand::<42>(&prk, &[&info]);
        assert_eq!(okm.as_ref(), okm2.as_ref());
    }
}
