//! Identifiers (design §3.4) and the signature input (§3.3).

use std::fmt;

use sha2::{Digest, Sha256};

macro_rules! id32 {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Lowercase base32 (RFC 4648, no padding), as shown to people.
            pub fn to_base32(&self) -> String {
                base32(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), &self.to_base32()[..12])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_base32()[..12])
            }
        }
    };
}

id32!(
    /// A key id: `SHA-256("MM1-KID" ‖ 0x00 ‖ alg ‖ public_key)`.
    Kid
);
id32!(
    /// An object id: `SHA-256("MM1-OID" ‖ 0x00 ‖ u16_be(t) ‖ body)`.
    Oid
);

/// A node's id is the key id of its Ed25519 identity key.
pub type NodeId = Kid;
/// A mesh's id is the object id of its genesis Charter.
pub type MeshId = Oid;

/// Key algorithms in key ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyAlg {
    Ed25519 = 0x01,
    X25519 = 0x02,
}

pub fn kid(alg: KeyAlg, public_key: &[u8]) -> Kid {
    let mut h = Sha256::new();
    h.update(b"MM1-KID\0");
    h.update([alg as u8]);
    h.update(public_key);
    Kid(h.finalize().into())
}

pub fn oid(t: u16, body: &[u8]) -> Oid {
    let mut h = Sha256::new();
    h.update(b"MM1-OID\0");
    h.update(t.to_be_bytes());
    h.update(body);
    Oid(h.finalize().into())
}

/// `"MM1-SIG" ‖ 0x00 ‖ u16_be(t) ‖ body`.
pub fn signature_input(t: u16, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(10 + body.len());
    m.extend_from_slice(b"MM1-SIG\0");
    m.extend_from_slice(&t.to_be_bytes());
    m.extend_from_slice(body);
    m
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The fingerprint shown for comparison out of band (§3.4): the first 20
/// bytes of a key id as 32 base32 characters, in 8 groups of 4.
pub fn fingerprint(k: &Kid) -> String {
    let s = base32(&k.0[..20]);
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648() {
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32(b"f"), "my");
    }

    #[test]
    fn fingerprint_shape() {
        let fp = fingerprint(&Kid([7; 32]));
        assert_eq!(fp.len(), 32 + 7);
        assert_eq!(fp.split(' ').count(), 8);
    }

    #[test]
    fn domain_separation() {
        assert_ne!(
            kid(KeyAlg::Ed25519, &[1; 32]),
            kid(KeyAlg::X25519, &[1; 32])
        );
        assert_ne!(oid(1, b"x"), oid(2, b"x"));
    }
}
