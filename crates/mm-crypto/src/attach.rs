//! Attachments (design §11.6): Padmé padding, STREAM encryption over
//! ChaCha20-Poly1305 in fixed-size chunks, chunk ids and the RFC 9162
//! Merkle root of the manifest.
//!
//! Chunk `i` of `count`: `ct_i = ChaCha20-Poly1305(key, nonce_prefix ‖
//! u32_be(i) ‖ last_flag, aad = "MM1-ATT" ‖ u32_be(count), chunk_i)`, with
//! `last_flag` 1 on the final chunk. `chunk_id_i = SHA-256("MM1-CHK" ‖ 0x00
//! ‖ ct_i)`; leaf = SHA-256(0x00 ‖ chunk_id), node = SHA-256(0x01 ‖ left ‖
//! right).

use mm_core::ids::{self, ChunkId, sha256};
use mm_core::params::Limits;
use mm_core::types::AttachmentRef;
use zeroize::Zeroizing;

use crate::body;
use crate::error::CryptoError;
use crate::hpke::{N_TAG, aead_open, aead_seal};
use crate::pad;
use crate::rng::SecureRng;

/// Smallest padded attachment (§11.6 step 1).
pub const MIN_PADDED_ATTACHMENT: usize = 4096;
/// Default chunk size; a Charter may choose 16 KiB to 1 MiB, powers of two.
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// The RFC 9162 §2.1.1 Merkle tree hash of a manifest.
pub fn merkle_root(ids: &[ChunkId]) -> [u8; 32] {
    match ids {
        [] => sha256(&[]),
        [one] => sha256(&[&[0x00], &one.0]),
        _ => {
            // The largest power of two smaller than the length.
            let k = 1usize << (usize::BITS - 1 - (ids.len() - 1).leading_zeros());
            sha256(&[&[0x01], &merkle_root(&ids[..k]), &merkle_root(&ids[k..])])
        }
    }
}

fn chunk_nonce(prefix: &[u8; 7], index: u32, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&index.to_be_bytes());
    n[11] = u8::from(last);
    n
}

fn chunk_aad(count: u32) -> Vec<u8> {
    [b"MM1-ATT".as_slice(), &count.to_be_bytes()].concat()
}

fn check_chunk_size(chunk_size: usize) -> Result<(), CryptoError> {
    if !chunk_size.is_power_of_two() || !(16 * 1024..=1024 * 1024).contains(&chunk_size) {
        return Err(CryptoError::Invalid("chunk size"));
    }
    Ok(())
}

/// An encrypted attachment: its reference for the Message and its chunks.
#[derive(Debug)]
pub struct EncryptedAttachment {
    pub reference: AttachmentRef,
    pub chunks: Vec<Vec<u8>>,
    pub chunk_ids: Vec<ChunkId>,
}

/// Encrypts a file for attachment.
pub fn encrypt(
    rng: &mut impl SecureRng,
    name: &str,
    mime: &str,
    data: &[u8],
    chunk_size: usize,
    compress: bool,
) -> Result<EncryptedAttachment, CryptoError> {
    check_chunk_size(chunk_size)?;
    let z = if compress {
        body::compress(data)?
    } else {
        None
    };
    let compressed = z.is_some();
    let payload = Zeroizing::new(z.unwrap_or_else(|| data.to_vec()));
    let padded = Zeroizing::new(pad::pad_padme(&payload, MIN_PADDED_ATTACHMENT));
    let count = u32::try_from(padded.len().div_ceil(chunk_size))
        .map_err(|_| CryptoError::TooLarge("attachment"))?;
    let key = Zeroizing::new(rng.bytes::<32>());
    let prefix: [u8; 7] = rng.bytes();
    let aad = chunk_aad(count);
    let mut chunks = Vec::with_capacity(count as usize);
    for (i, piece) in padded.chunks(chunk_size).enumerate() {
        let i = i as u32;
        chunks.push(aead_seal(
            &key,
            &chunk_nonce(&prefix, i, i + 1 == count),
            &aad,
            piece,
        )?);
    }
    let chunk_ids: Vec<ChunkId> = chunks.iter().map(|c| ids::chunk_id(c)).collect();
    let reference = AttachmentRef {
        name: name.to_owned(),
        mime: mime.to_owned(),
        size: data.len() as u64,
        key: *key,
        nonce_prefix: prefix,
        chunk_size: chunk_size as u64,
        count: u64::from(count),
        root: merkle_root(&chunk_ids),
        compressed,
    };
    Ok(EncryptedAttachment {
        reference,
        chunks,
        chunk_ids,
    })
}

/// A manifest whose Merkle root and count match an attachment's reference.
/// Checked once, so that decrypting every chunk stays linear.
#[derive(Clone, Copy, Debug)]
pub struct Manifest<'a> {
    ids: &'a [ChunkId],
    count: u32,
    chunk_size: usize,
}

impl<'a> Manifest<'a> {
    /// Checks the reference's chunk size and count, and the manifest
    /// against its root.
    pub fn verify(r: &AttachmentRef, ids: &'a [ChunkId]) -> Result<Self, CryptoError> {
        let chunk_size =
            usize::try_from(r.chunk_size).map_err(|_| CryptoError::Invalid("chunk size"))?;
        check_chunk_size(chunk_size)?;
        let count = u32::try_from(r.count).map_err(|_| CryptoError::Invalid("chunk count"))?;
        if count == 0 || ids.len() as u64 != r.count || merkle_root(ids) != r.root {
            return Err(CryptoError::Mismatch("manifest root"));
        }
        Ok(Self {
            ids,
            count,
            chunk_size,
        })
    }
}

/// Decrypts one chunk after checking its id against a verified manifest.
pub fn decrypt_chunk(
    r: &AttachmentRef,
    manifest: &Manifest<'_>,
    index: u32,
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let count = manifest.count;
    if index >= count || ids::chunk_id(ct) != manifest.ids[index as usize] {
        return Err(CryptoError::Mismatch("chunk id"));
    }
    if ct.len() > manifest.chunk_size + N_TAG {
        return Err(CryptoError::TooLarge("chunk"));
    }
    aead_open(
        &r.key,
        &chunk_nonce(&r.nonce_prefix, index, index + 1 == count),
        &chunk_aad(count),
        ct,
    )
}

/// Decrypts a whole attachment: the stated size checked against
/// `max_message_bytes` (which counts attachments, design §15) before any
/// work, the manifest checked once, every chunk checked, padding stripped,
/// decompressed within the stated size, which must match exactly. The
/// stated size is the sender's word, so the design limit bounds it too.
pub fn decrypt(
    r: &AttachmentRef,
    chunks: &[Vec<u8>],
    limits: &Limits,
) -> Result<Vec<u8>, CryptoError> {
    let size = usize::try_from(r.size)
        .ok()
        .filter(|s| *s <= limits.max_message_bytes)
        .ok_or(CryptoError::TooLarge("attachment"))?;
    let ids: Vec<ChunkId> = chunks.iter().map(|c| ids::chunk_id(c)).collect();
    let manifest = Manifest::verify(r, &ids)?;
    let mut padded = Zeroizing::new(Vec::new());
    for (i, ct) in chunks.iter().enumerate() {
        let i = u32::try_from(i).map_err(|_| CryptoError::TooLarge("attachment"))?;
        padded.extend_from_slice(&decrypt_chunk(r, &manifest, i, ct)?);
    }
    let payload = pad::unpad(&padded)?;
    let data = if r.compressed {
        body::decompress_bounded(payload, size)?
    } else {
        payload.to_vec()
    };
    if data.len() != size {
        return Err(CryptoError::Mismatch("attachment size"));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    #[test]
    fn merkle_shapes() {
        let ids: Vec<ChunkId> = (0..5u8).map(|i| ChunkId([i; 32])).collect();
        let leaf = |i: usize| sha256(&[&[0x00], &ids[i].0]);
        let node = |a: [u8; 32], b: [u8; 32]| sha256(&[&[0x01], &a, &b]);
        assert_eq!(merkle_root(&ids[..1]), leaf(0));
        assert_eq!(merkle_root(&ids[..2]), node(leaf(0), leaf(1)));
        assert_eq!(
            merkle_root(&ids[..3]),
            node(node(leaf(0), leaf(1)), leaf(2))
        );
        assert_eq!(
            merkle_root(&ids),
            node(
                node(node(leaf(0), leaf(1)), node(leaf(2), leaf(3))),
                leaf(4)
            )
        );
    }

    #[test]
    fn stream_round_trip_and_tampering() {
        let mut rng = SeededRng::from_u64(11);
        let limits = Limits::default();
        let data: Vec<u8> = (0..150_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let enc = encrypt(
            &mut rng,
            "a.bin",
            "application/octet-stream",
            &data,
            16 * 1024,
            false,
        )
        .unwrap();
        assert!(enc.reference.count > 1);
        assert_eq!(decrypt(&enc.reference, &enc.chunks, &limits).unwrap(), data);
        // Dropping the last chunk, swapping two, or flipping a bit fails.
        let mut short = enc.chunks.clone();
        short.pop();
        assert!(decrypt(&enc.reference, &short, &limits).is_err());
        let mut swapped = enc.chunks.clone();
        swapped.swap(0, 1);
        assert!(decrypt(&enc.reference, &swapped, &limits).is_err());
        let mut flipped = enc.chunks.clone();
        flipped[2][5] ^= 1;
        assert!(decrypt(&enc.reference, &flipped, &limits).is_err());
        // Compression of text-like data.
        let text = vec![b'x'; 40_000];
        let enc = encrypt(&mut rng, "t.txt", "text/plain", &text, 16 * 1024, true).unwrap();
        assert!(enc.reference.compressed);
        assert_eq!(decrypt(&enc.reference, &enc.chunks, &limits).unwrap(), text);
        assert!(encrypt(&mut rng, "x", "y", &text, 1000, false).is_err());
        // A reference with an unsupported chunk size is refused, not a panic.
        let mut bad = enc.reference.clone();
        for size in [u64::MAX, 0, 1000, 1 << 21] {
            bad.chunk_size = size;
            assert!(
                decrypt(&bad, &enc.chunks, &limits).is_err(),
                "chunk size {size}"
            );
        }
    }

    #[test]
    fn stated_sizes_are_bounded_by_the_message_limit() {
        let mut rng = SeededRng::from_u64(12);
        let limits = Limits {
            max_message_bytes: 64 * 1024,
            ..Limits::default()
        };
        // 1 MiB of zeros compresses to a few hundred bytes.
        let data = vec![0u8; 1 << 20];
        let enc = encrypt(&mut rng, "z", "text/plain", &data, 16 * 1024, true).unwrap();
        assert!(enc.reference.compressed);
        assert!(enc.chunks.iter().map(Vec::len).sum::<usize>() < 8 * 1024);
        // Its true size is over the limit: refused before any work.
        assert_eq!(
            decrypt(&enc.reference, &enc.chunks, &limits).unwrap_err(),
            CryptoError::TooLarge("attachment")
        );
        // A size of u64::MAX is refused, not wrapped.
        let mut lie = enc.reference.clone();
        lie.size = u64::MAX;
        assert!(decrypt(&lie, &enc.chunks, &limits).is_err());
        // A size within the limit that understates the content stops the
        // decompression at the stated size.
        lie.size = 60 * 1024;
        assert_eq!(
            decrypt(&lie, &enc.chunks, &limits).unwrap_err(),
            CryptoError::TooLarge("message")
        );
        // Under the default limit the same attachment opens.
        assert_eq!(
            decrypt(&enc.reference, &enc.chunks, &Limits::default()).unwrap(),
            data
        );
    }
}
