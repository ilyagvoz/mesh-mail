//! Identifiers (design §3.4): key ids, object ids, mesh, node and mailbox
//! ids, message ids and chunk ids, and how ids are shown to people.
//!
//! Every hash input starts with its own label, so an id of one kind can never
//! equal an id of another kind computed over the same bytes.

use std::fmt;

use sha2::{Digest, Sha256};

pub use crate::message::MessageId;

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

macro_rules! id32 {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<[u8; 32]> for $name {
            fn from(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&base32(&self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self)
            }
        }
    };
}

id32!(
    /// Key id: `SHA-256("MM1-KID" ‖ 0x00 ‖ alg ‖ public_key)`.
    Kid
);
id32!(
    /// Object id: `SHA-256("MM1-OID" ‖ 0x00 ‖ u16_be(t) ‖ body)`. It names a
    /// statement, not one signature over it.
    Oid
);
id32!(
    /// The mesh id: the `oid` of the genesis Charter.
    MeshId
);
id32!(
    /// `SHA-256("MM1-CHK" ‖ 0x00 ‖ ciphertext_chunk)`.
    ChunkId
);

/// A node id is the key id of the node's Ed25519 identity key.
pub type NodeId = Kid;

/// The `eid` of an Envelope is its object id.
pub type Eid = Oid;

/// 16 random bytes chosen by the home node when an account is created.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MailboxId(pub [u8; 16]);

impl MailboxId {
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl AsRef<[u8]> for MailboxId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for MailboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base32(&self.0))
    }
}

impl fmt::Debug for MailboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MailboxId({self})")
    }
}

/// The algorithm byte in a key id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyAlg {
    Ed25519 = 0x01,
    X25519 = 0x02,
    /// An X-Wing public key (suite 2, design v1.4 §3.4).
    XWing = 0x03,
}

impl KeyAlg {
    /// The algorithm of a KEM public key of crypto suite `suite`: X25519 in
    /// suite 1, X-Wing in suite 2 (§3.4, §11.3 `mek`).
    pub fn of_kem_suite(suite: u64) -> Option<Self> {
        match suite {
            1 => Some(Self::X25519),
            2 => Some(Self::XWing),
            _ => None,
        }
    }

    /// The length of a public key of this algorithm.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 => 32,
            Self::XWing => 1216,
        }
    }
}

/// The key id of a public key.
pub fn kid(alg: KeyAlg, public_key: &[u8]) -> Kid {
    Kid(sha256(&[b"MM1-KID\0", &[alg as u8], public_key]))
}

/// The object id of a statement body of type `t`.
pub fn oid(t: u16, body: &[u8]) -> Oid {
    Oid(sha256(&[b"MM1-OID\0", &t.to_be_bytes(), body]))
}

/// `msg_id = SHA-256("MM1-MID" ‖ 0x00 ‖ body_salt ‖ key_commit ‖ sealed_body)`.
pub fn msg_id(body_salt: &[u8; 32], key_commit: &[u8; 32], sealed_body: &[u8]) -> MessageId {
    MessageId(sha256(&[b"MM1-MID\0", body_salt, key_commit, sealed_body]))
}

/// The id of one encrypted attachment chunk.
pub fn chunk_id(ciphertext_chunk: &[u8]) -> ChunkId {
    ChunkId(sha256(&[b"MM1-CHK\0", ciphertext_chunk]))
}

/// The recipient digest of a Submit statement: SHA-256 of the recipients'
/// mailbox ids, sorted and concatenated.
pub fn rcpt_digest(mailboxes: &[MailboxId]) -> [u8; 32] {
    let mut sorted = mailboxes.to_vec();
    sorted.sort();
    let mut h = Sha256::new();
    for m in &sorted {
        h.update(m.0);
    }
    h.finalize().into()
}

/// Lowercase RFC 4648 base32 with no padding, as ids are shown to people.
pub fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u16 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[usize::from((acc >> bits) & 0x1f)] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[usize::from((acc << (5 - bits)) & 0x1f)] as char);
    }
    out
}

/// The fingerprint shown for comparing a key: the first 20 bytes of its kid
/// as 32 base32 characters, in 8 groups of 4.
pub fn fingerprint(kid: &Kid) -> String {
    group_fingerprint(&kid.0[..20])
}

/// The safety number of two users: the fingerprint of
/// `SHA-256("MM1-SAFETY" ‖ min(uik_a, uik_b) ‖ max(uik_a, uik_b))`, over the
/// two identity keys' kids. It is the same whichever user computes it.
pub fn safety_number(uik_a: &Kid, uik_b: &Kid) -> String {
    let (lo, hi) = if uik_a <= uik_b {
        (uik_a, uik_b)
    } else {
        (uik_b, uik_a)
    };
    let digest = sha256(&[b"MM1-SAFETY", &lo.0, &hi.0]);
    group_fingerprint(&digest[..20])
}

fn group_fingerprint(twenty: &[u8]) -> String {
    let chars = base32(twenty);
    let groups: Vec<&str> = (0..8).map(|i| &chars[i * 4..i * 4 + 4]).collect();
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors_in_lowercase() {
        // RFC 4648 §10, lowercased and without padding.
        for (input, expect) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32(input.as_bytes()), expect, "{input}");
        }
    }

    #[test]
    fn ids_are_domain_separated() {
        let pk = [7u8; 32];
        assert_ne!(kid(KeyAlg::Ed25519, &pk), kid(KeyAlg::X25519, &pk));
        assert_ne!(oid(8, b"x"), oid(9, b"x"));
        assert_ne!(oid(8, &pk).0, kid(KeyAlg::Ed25519, &pk).0);
    }

    #[test]
    fn id_hash_inputs_are_as_specified() {
        let pk = [1u8; 32];
        let mut input = b"MM1-KID\0\x01".to_vec();
        input.extend_from_slice(&pk);
        assert_eq!(kid(KeyAlg::Ed25519, &pk).0, sha256(&[&input]));

        let mut input = b"MM1-OID\0\x00\x30".to_vec();
        input.extend_from_slice(b"body");
        assert_eq!(oid(48, b"body").0, sha256(&[&input]));

        let mut input = b"MM1-MID\0".to_vec();
        input.extend_from_slice(&[2u8; 32]);
        input.extend_from_slice(&[3u8; 32]);
        input.extend_from_slice(b"sealed");
        assert_eq!(msg_id(&[2; 32], &[3; 32], b"sealed").0, sha256(&[&input]));

        assert_eq!(chunk_id(b"c").0, sha256(&[b"MM1-CHK\0c"]));
    }

    #[test]
    fn fingerprints_have_eight_groups_of_four() {
        let fp = fingerprint(&Kid([0xab; 32]));
        assert_eq!(fp.len(), 32 + 7);
        assert_eq!(fp.split(' ').count(), 8);
        assert!(fp.split(' ').all(|g| g.len() == 4));
    }

    #[test]
    fn safety_numbers_are_symmetric() {
        let a = Kid([1; 32]);
        let b = Kid([2; 32]);
        assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
        assert_ne!(safety_number(&a, &b), safety_number(&a, &a));
    }

    #[test]
    fn recipient_digest_ignores_order() {
        let a = MailboxId([1; 16]);
        let b = MailboxId([2; 16]);
        assert_eq!(rcpt_digest(&[a, b]), rcpt_digest(&[b, a]));
        let mut cat = [0u8; 32];
        cat[..16].copy_from_slice(&a.0);
        cat[16..].copy_from_slice(&b.0);
        assert_eq!(rcpt_digest(&[b, a]), sha256(&[&cat]));
    }
}
