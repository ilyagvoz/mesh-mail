//! The sealed message body (design §11.3 steps 2–4) and its opening
//! (§11.4, device checks 2 and 3).

use std::io::Read as _;

use mm_core::MessageId;
use mm_core::ids::{self, sha256};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke::{N_TAG, aead_open, aead_seal};
use crate::kdf;
use crate::pad;

/// zstd level for message bodies (§11.3 step 2).
pub const ZSTD_LEVEL: i32 = 3;

const FLAG_PLAIN: u8 = 0x00;
const FLAG_ZSTD: u8 = 0x01;
const ZERO_NONCE: [u8; 12] = [0; 12];

/// `key_commit = SHA-256("MM1-KC" ‖ 0x00 ‖ CEK ‖ body_salt)`.
pub fn key_commit(cek: &[u8; 32], body_salt: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"MM1-KC\0", cek, body_salt])
}

/// `bk = HKDF-SHA256(salt = body_salt, ikm = CEK, info = "MM1-BODY")`.
fn body_key(cek: &[u8; 32], body_salt: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    kdf::hkdf::<32>(body_salt, &[cek], &[b"MM1-BODY"])
}

fn body_aad(key_commit: &[u8; 32]) -> Vec<u8> {
    [b"MM1-BODY".as_slice(), key_commit].concat()
}

/// `P = 0x01 ‖ zstd(SM, 3)`, or `0x00 ‖ SM` when compression is off or
/// does not shrink the message.
pub fn encode_payload(sm: &[u8], compress: bool) -> Result<Vec<u8>, CryptoError> {
    if compress && let Some(z) = self::compress(sm)? {
        let mut p = Vec::with_capacity(z.len() + 1);
        p.push(FLAG_ZSTD);
        p.extend_from_slice(&z);
        return Ok(p);
    }
    let mut p = Vec::with_capacity(sm.len() + 1);
    p.push(FLAG_PLAIN);
    p.extend_from_slice(sm);
    Ok(p)
}

/// Reverses [`encode_payload`], refusing output over `max` bytes.
pub fn decode_payload(p: &[u8], max: usize) -> Result<Vec<u8>, CryptoError> {
    match p.split_first() {
        Some((&FLAG_PLAIN, sm)) if sm.len() <= max => Ok(sm.to_vec()),
        Some((&FLAG_PLAIN, _)) => Err(CryptoError::TooLarge("message")),
        Some((&FLAG_ZSTD, z)) => decompress_bounded(z, max),
        _ => Err(CryptoError::Invalid("payload flag")),
    }
}

/// zstd compression at the body level, or `None` when it does not shrink.
pub(crate) fn compress(data: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
    let z = zstd::bulk::compress(data, ZSTD_LEVEL)
        .map_err(|_| CryptoError::Invalid("zstd compression failed"))?;
    Ok((z.len() < data.len()).then_some(z))
}

/// The largest zstd window a decoder accepts for output of at most `max`
/// bytes: the smallest power of two that holds `max`, but never under 2^23
/// (8 MiB, the window the zstd format asks every decoder to support, so
/// other encoders' frames still open) and never over 2^27 (zstd's own
/// default limit). A frame header that asks for more is refused rather
/// than allocated.
pub(crate) fn window_log_for(max: usize) -> u32 {
    let need = usize::BITS - max.saturating_sub(1).leading_zeros();
    need.clamp(23, 27)
}

/// zstd decompression that refuses output over `max` bytes, with the
/// window bounded by [`window_log_for`].
pub(crate) fn decompress_bounded(z: &[u8], max: usize) -> Result<Vec<u8>, CryptoError> {
    let mut decoder =
        zstd::stream::read::Decoder::new(z).map_err(|_| CryptoError::Invalid("zstd stream"))?;
    decoder
        .window_log_max(window_log_for(max))
        .map_err(|_| CryptoError::Invalid("zstd stream"))?;
    let mut out = Vec::new();
    decoder
        .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| CryptoError::Invalid("zstd stream"))?;
    if out.len() > max {
        return Err(CryptoError::TooLarge("message"));
    }
    Ok(out)
}

/// A sealed body and the ids that commit to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBody {
    pub body_salt: [u8; 32],
    pub key_commit: [u8; 32],
    /// The ciphertext, tag included.
    pub sealed_body: Vec<u8>,
    pub msg_id: MessageId,
}

impl SealedBody {
    /// Whether the body fits in an Envelope (`inline_body_max`, tag
    /// included). A longer body travels as a `message/x-mm1-body`
    /// attachment (§11.6).
    pub fn is_inline(&self, limits: &Limits) -> bool {
        self.sealed_body.len() <= limits.inline_body_max
    }
}

/// Seals the signed Message `sm` under `cek` (§11.3 steps 2–4).
pub fn seal_body(
    sm: &SignedObject,
    cek: &[u8; 32],
    body_salt: &[u8; 32],
    compress: bool,
    limits: &Limits,
) -> Result<SealedBody, CryptoError> {
    let bytes = sm.to_bytes();
    if bytes.len() > limits.max_message_bytes {
        return Err(CryptoError::TooLarge("message"));
    }
    let p = Zeroizing::new(encode_payload(&bytes, compress)?);
    let padded = Zeroizing::new(pad::pad_padme(&p, limits.min_padded_body));
    let kc = key_commit(cek, body_salt);
    let sealed_body = aead_seal(
        &body_key(cek, body_salt),
        &ZERO_NONCE,
        &body_aad(&kc),
        &padded,
    )?;
    debug_assert_eq!(sealed_body.len(), padded.len() + N_TAG);
    Ok(SealedBody {
        body_salt: *body_salt,
        key_commit: kc,
        msg_id: ids::msg_id(body_salt, &kc, &sealed_body),
        sealed_body,
    })
}

/// Why a body did not open, in the order of the device checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The CEK does not match `key_commit` (code 6).
    KeyCommit,
    /// The body does not decrypt, unpad, decompress or decode (code 7).
    Content(CryptoError),
}

/// Opens a sealed body with a CEK: checks `key_commit` (code 6), then
/// decrypts, strips padding, decompresses within `max_message_bytes` and
/// decodes one type-48 SignedObject (code 7).
pub fn open_body(
    cek: &[u8; 32],
    body_salt: &[u8; 32],
    key_commit_claimed: &[u8; 32],
    sealed_body: &[u8],
    limits: &Limits,
) -> Result<SignedObject, BodyError> {
    let kc = key_commit(cek, body_salt);
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        &kc[..],
        &key_commit_claimed[..],
    )) {
        return Err(BodyError::KeyCommit);
    }
    let padded = aead_open(
        &body_key(cek, body_salt),
        &ZERO_NONCE,
        &body_aad(&kc),
        sealed_body,
    )
    .map_err(BodyError::Content)?;
    let p = pad::unpad(&padded).map_err(BodyError::Content)?;
    let sm =
        Zeroizing::new(decode_payload(p, limits.max_message_bytes).map_err(BodyError::Content)?);
    SignedObject::decode_message(&sm, limits).map_err(|e| BodyError::Content(e.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mm_core::object::ObjectType;

    #[test]
    fn payload_flags_and_bounds() {
        let text = vec![b'a'; 5000];
        let p = encode_payload(&text, true).unwrap();
        assert_eq!(p[0], FLAG_ZSTD);
        assert!(p.len() < 200);
        assert_eq!(decode_payload(&p, 5000).unwrap(), text);
        assert_eq!(
            decode_payload(&p, 4999),
            Err(CryptoError::TooLarge("message"))
        );
        let random: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(167).wrapping_add(13))
            .collect();
        assert_eq!(encode_payload(&random, true).unwrap()[0], FLAG_PLAIN);
        assert_eq!(encode_payload(&text, false).unwrap()[0], FLAG_PLAIN);
        assert!(decode_payload(&[2, 1, 2], 10).is_err());
        assert!(decode_payload(&[], 10).is_err());
        assert!(decode_payload(&[FLAG_ZSTD, 1, 2, 3], 10).is_err());
        // The largest bound neither overflows nor panics.
        assert_eq!(decompress_bounded(&p[1..], usize::MAX).unwrap(), text);
    }

    #[test]
    fn zstd_windows_are_bounded() {
        assert_eq!(window_log_for(0), 23);
        assert_eq!(window_log_for(4096), 23);
        assert_eq!(window_log_for(25 << 20), 25);
        assert_eq!(window_log_for(32 << 20), 25);
        assert_eq!(window_log_for((32 << 20) + 1), 26);
        assert_eq!(window_log_for(usize::MAX), 27);
        // A frame that asks for a 2^25 window is refused under a 1 MiB
        // bound, not allocated, and opens under a 32 MiB one.
        let data = vec![7u8; 1 << 16];
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(25).unwrap();
        std::io::Write::write_all(&mut enc, &data).unwrap();
        let z = enc.finish().unwrap();
        assert!(decompress_bounded(&z, 1 << 20).is_err());
        assert_eq!(decompress_bounded(&z, 32 << 20).unwrap(), data);
        // A level-3 frame of the same data opens.
        let z3 = zstd::bulk::compress(&data, ZSTD_LEVEL).unwrap();
        assert_eq!(decompress_bounded(&z3, 1 << 16).unwrap(), data);
    }

    #[test]
    fn body_round_trip_and_failures() {
        let limits = Limits::default();
        let sm = SignedObject::from_parts(ObjectType::Message, vec![0xa0], [9; 64]);
        let (cek, salt) = ([1; 32], [2; 32]);
        let sealed = seal_body(&sm, &cek, &salt, true, &limits).unwrap();
        assert_eq!(sealed.sealed_body.len(), limits.min_padded_body + N_TAG);
        assert!(sealed.is_inline(&limits));
        assert_eq!(
            sealed.msg_id,
            ids::msg_id(&salt, &sealed.key_commit, &sealed.sealed_body)
        );
        let opened = open_body(
            &cek,
            &salt,
            &sealed.key_commit,
            &sealed.sealed_body,
            &limits,
        )
        .unwrap();
        assert_eq!(opened, sm);
        assert_eq!(
            open_body(
                &[3; 32],
                &salt,
                &sealed.key_commit,
                &sealed.sealed_body,
                &limits
            ),
            Err(BodyError::KeyCommit)
        );
        let mut bad = sealed.sealed_body.clone();
        bad[0] ^= 1;
        assert_eq!(
            open_body(&cek, &salt, &sealed.key_commit, &bad, &limits),
            Err(BodyError::Content(CryptoError::DecryptFailed))
        );
    }
}
