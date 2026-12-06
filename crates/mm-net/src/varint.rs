//! QUIC variable-length integers (RFC 9000 §16), used as the frame length
//! prefix (design §8.5).

/// The largest value a QUIC varint can hold: 2^62 − 1.
pub const MAX: u64 = (1 << 62) - 1;

/// Appends `v` in the shortest QUIC varint form.
///
/// # Panics
/// If `v` exceeds [`MAX`].
pub fn encode(v: u64, out: &mut Vec<u8>) {
    assert!(v <= MAX, "varint out of range: {v}");
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// How many bytes a varint takes, from its first byte.
pub fn len_from_first(first: u8) -> usize {
    1 << (first >> 6)
}

/// Decodes a varint from the start of `buf`: the value and the bytes used.
/// `None` if `buf` is too short.
pub fn decode(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = len_from_first(first);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_at_every_boundary() {
        for v in [0, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30, MAX] {
            let mut buf = Vec::new();
            encode(v, &mut buf);
            assert_eq!(decode(&buf), Some((v, buf.len())), "{v}");
            assert_eq!(len_from_first(buf[0]), buf.len());
        }
    }

    #[test]
    fn rfc9000_examples() {
        // RFC 9000 Appendix A.1.
        assert_eq!(
            decode(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]),
            Some((151_288_809_941_952_652, 8))
        );
        assert_eq!(decode(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494_878_333, 4)));
        assert_eq!(decode(&[0x7b, 0xbd]), Some((15_293, 2)));
        assert_eq!(decode(&[0x25]), Some((37, 1)));
        assert_eq!(decode(&[0x7b]), None);
    }
}
