//! Padmé lengths and ISO/IEC 7816-4 padding (design §4.1, §11.3, §11.5).
//!
//! Padding is `0x80` then zero bytes. Stripping is strict: the last non-zero
//! byte must be `0x80`, and only zero bytes may follow it.

use crate::error::CryptoError;

/// The read-receipt capsule block (§11.5).
pub const CAPSULE_BLOCK: usize = 512;

/// The Padmé length for `len` bytes (Nikitin et al., PETS 2019): `len`
/// rounded up so that only the top `⌊log2 ⌊log2 len⌋⌋ + 1` bits of the
/// exponent's mantissa may be set.
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros();
    let s = u32::BITS - e.leading_zeros(); // ⌊log2 e⌋ + 1
    let last_bits = e - s;
    let mask = (1usize << last_bits) - 1;
    len.saturating_add(mask) & !mask
}

/// The padded length of `len` bytes of body or recipient list:
/// `max(min_padded, Padmé(len + 1))` (§11.3).
pub fn padded_len(len: usize, min_padded: usize) -> usize {
    min_padded.max(padme(len + 1))
}

/// `data ‖ 0x80 ‖ 0x00…` to exactly `target` bytes.
pub fn pad_to(data: &[u8], target: usize) -> Result<Vec<u8>, CryptoError> {
    if target <= data.len() {
        return Err(CryptoError::Invalid("padding target too short"));
    }
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(target, 0);
    Ok(out)
}

/// Pads a body or a recipient list (§11.3 step 3 and step 6).
pub fn pad_padme(data: &[u8], min_padded: usize) -> Vec<u8> {
    let target = padded_len(data.len(), min_padded);
    match pad_to(data, target) {
        Ok(v) => v,
        Err(_) => unreachable!("Padmé(len + 1) > len"),
    }
}

/// Strips padding strictly.
pub fn unpad(data: &[u8]) -> Result<&[u8], CryptoError> {
    let last = data
        .iter()
        .rposition(|b| *b != 0)
        .ok_or(CryptoError::BadPadding)?;
    if data[last] != 0x80 {
        return Err(CryptoError::BadPadding);
    }
    Ok(&data[..last])
}

/// `pad512(x)`: `x ‖ 0x80 ‖ 0x00…` to the smallest multiple of 512 bytes
/// that is at least `len(x) + 1` (§11.5).
pub fn pad512(data: &[u8]) -> Vec<u8> {
    let target = (data.len() + 1).div_ceil(CAPSULE_BLOCK) * CAPSULE_BLOCK;
    match pad_to(data, target) {
        Ok(v) => v,
        Err(_) => unreachable!("the target exceeds the length"),
    }
}

/// Strips `pad512` and also requires the padded length to be exactly the
/// one `pad512` gives, so a capsule has one valid form.
pub fn unpad512(data: &[u8]) -> Result<&[u8], CryptoError> {
    let inner = unpad(data)?;
    if (inner.len() + 1).div_ceil(CAPSULE_BLOCK) * CAPSULE_BLOCK != data.len() {
        return Err(CryptoError::BadPadding);
    }
    Ok(inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn padme_values() {
        // Values from the PURBs paper's definition, worked by hand.
        assert_eq!(padme(0), 0);
        assert_eq!(padme(1), 1);
        assert_eq!(padme(2), 2);
        assert_eq!(padme(9), 10);
        assert_eq!(padme(100), 104);
        assert_eq!(padme(1000), 1024);
        assert_eq!(padme(1025), 1088);
        assert_eq!(padme(8176), 8192);
        assert_eq!(padme(10_000), 10_240);
        assert_eq!(padded_len(10, 1024), 1024);
        assert_eq!(padded_len(1024, 1024), 1088);
    }

    #[test]
    fn strict_unpadding() {
        assert_eq!(unpad(&[1, 2, 0x80, 0, 0]).unwrap(), &[1, 2]);
        assert_eq!(unpad(&[0x80]).unwrap(), &[] as &[u8]);
        assert_eq!(unpad(&[1, 2, 0x81, 0]), Err(CryptoError::BadPadding));
        assert_eq!(unpad(&[0, 0, 0]), Err(CryptoError::BadPadding));
        assert_eq!(unpad(&[]), Err(CryptoError::BadPadding));
        assert_eq!(unpad(&[1, 2, 3]), Err(CryptoError::BadPadding));
    }

    #[test]
    fn capsule_padding() {
        let p = pad512(&[7; 300]);
        assert_eq!(p.len(), 512);
        assert_eq!(unpad512(&p).unwrap(), &[7; 300]);
        assert_eq!(pad512(&[7; 511]).len(), 512);
        assert_eq!(pad512(&[7; 512]).len(), 1024);
        // Padding that strips but has the wrong length is refused.
        let long = pad_to(&[7; 300], 1024).unwrap();
        assert_eq!(unpad512(&long), Err(CryptoError::BadPadding));
    }

    proptest! {
        #[test]
        fn padme_overhead_is_bounded(len in 2usize..(1 << 26)) {
            let p = padme(len);
            prop_assert!(p >= len);
            // At most 12% overhead (§4.1).
            prop_assert!((p - len) as f64 <= len as f64 * 0.12 + 1.0);
            prop_assert_eq!(padme(p), p);
        }

        #[test]
        fn pad_round_trips(data in proptest::collection::vec(any::<u8>(), 0..3000), min in 0usize..2048) {
            let padded = pad_padme(&data, min);
            prop_assert_eq!(padded.len(), padded_len(data.len(), min));
            prop_assert_eq!(unpad(&padded).unwrap(), data.as_slice());
            let capsule = pad512(&data);
            prop_assert_eq!(capsule.len() % CAPSULE_BLOCK, 0);
            prop_assert_eq!(unpad512(&capsule).unwrap(), data.as_slice());
        }
    }
}
