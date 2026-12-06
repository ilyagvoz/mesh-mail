//! Chunked objects: chunk ids and the Merkle root over them (design §11.6).
//!
//! An object too large for one frame (a long body, an attachment) is split
//! into `chunk_size` pieces. Each chunk is named by
//! `SHA-256("MM1-CHK" ‖ 0x00 ‖ chunk)`; the manifest is the list of chunk
//! ids, and the object's root is the RFC 9162 Merkle tree hash of the ids
//! (leaf = SHA-256(0x00 ‖ id), node = SHA-256(0x01 ‖ left ‖ right)).
//! Nodes see only roots, ids and sizes; the chunks themselves are already
//! encrypted by the sending client.

use sha2::{Digest, Sha256};

pub type ChunkId = [u8; 32];
pub type Root = [u8; 32];

/// The AEAD tag each encrypted chunk carries beyond its plaintext.
pub const CHUNK_TAG: u64 = 16;

/// The largest `chunk_size` a Charter may choose (design §11.6).
pub const MAX_CHUNK_SIZE: u64 = 1 << 20;

/// A chunked object as an item references it (Envelope key 26): its root,
/// how many chunks it has and their size. The root commits to the chunk
/// ids, so to their count; `chunk_size` is what the item's signer says.
/// A node takes both from the item, never from whoever serves the
/// manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChunkRef {
    pub root: Root,
    pub count: u64,
    pub chunk_size: u64,
}

impl ChunkRef {
    /// The longest a chunk of this object may be: every chunk but the last
    /// is `chunk_size` plaintext bytes plus the tag; the last is shorter.
    pub fn max_chunk_len(&self) -> u64 {
        self.chunk_size + CHUNK_TAG
    }
}

pub fn chunk_id(data: &[u8]) -> ChunkId {
    let mut h = Sha256::new();
    h.update(b"MM1-CHK\0");
    h.update(data);
    h.finalize().into()
}

/// RFC 9162 §2.1.1 Merkle tree hash over chunk ids.
pub fn merkle_root(ids: &[ChunkId]) -> Root {
    match ids.len() {
        0 => Sha256::digest([]).into(),
        1 => {
            let mut h = Sha256::new();
            h.update([0x00]);
            h.update(ids[0]);
            h.finalize().into()
        }
        n => {
            // The largest power of two smaller than n.
            let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
            let left = merkle_root(&ids[..k]);
            let right = merkle_root(&ids[k..]);
            let mut h = Sha256::new();
            h.update([0x01]);
            h.update(left);
            h.update(right);
            h.finalize().into()
        }
    }
}

/// Splits `data` into chunks of `chunk_size` (the last may be shorter):
/// the chunks, their ids, and the root.
pub fn split(data: &[u8], chunk_size: usize) -> (Vec<Vec<u8>>, Vec<ChunkId>, Root) {
    let (chunks, ids, r) = split_ref(data, chunk_size);
    (chunks, ids, r.root)
}

/// As [`split`], with the reference an item carries.
pub fn split_ref(data: &[u8], chunk_size: usize) -> (Vec<Vec<u8>>, Vec<ChunkId>, ChunkRef) {
    assert!(chunk_size > 0, "chunk size must be positive");
    let chunks: Vec<Vec<u8>> = if data.is_empty() {
        vec![Vec::new()]
    } else {
        data.chunks(chunk_size).map(<[u8]>::to_vec).collect()
    };
    let ids: Vec<ChunkId> = chunks.iter().map(|c| chunk_id(c)).collect();
    let r = ChunkRef {
        root: merkle_root(&ids),
        count: ids.len() as u64,
        chunk_size: chunk_size as u64,
    };
    (chunks, ids, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(id: &ChunkId) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0]);
        h.update(id);
        h.finalize().into()
    }

    fn node(l: [u8; 32], r: [u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    }

    #[test]
    fn root_matches_rfc9162_shape() {
        let ids: Vec<ChunkId> = (0..3u8).map(|i| chunk_id(&[i])).collect();
        // Three leaves split 2 + 1.
        let expect = node(node(leaf(&ids[0]), leaf(&ids[1])), leaf(&ids[2]));
        assert_eq!(merkle_root(&ids), expect);
        let five: Vec<ChunkId> = (0..5u8).map(|i| chunk_id(&[i])).collect();
        let left = node(
            node(leaf(&five[0]), leaf(&five[1])),
            node(leaf(&five[2]), leaf(&five[3])),
        );
        assert_eq!(merkle_root(&five), node(left, leaf(&five[4])));
    }

    #[test]
    fn split_covers_the_data() {
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let (chunks, ids, root) = split(&data, 4096);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks.concat(), data);
        assert_eq!(ids[2], chunk_id(&data[8192..]));
        assert_eq!(root, merkle_root(&ids));
    }
}
