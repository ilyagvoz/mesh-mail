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
    assert!(chunk_size > 0, "chunk size must be positive");
    let chunks: Vec<Vec<u8>> = if data.is_empty() {
        vec![Vec::new()]
    } else {
        data.chunks(chunk_size).map(<[u8]>::to_vec).collect()
    };
    let ids: Vec<ChunkId> = chunks.iter().map(|c| chunk_id(c)).collect();
    let root = merkle_root(&ids);
    (chunks, ids, root)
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
