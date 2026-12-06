//! Per-recipient key wrapping from the wrap seed (design v1.2 §11.3 step 5,
//! §11.4) and the wrap hash that binds the escrowed halves.
//!
//! For recipient mailbox `m` of message `msg_id`:
//!
//! - `rs = HKDF(salt = msg_id, ikm = wrap_seed, info = "MM1-RS" ‖ m)`
//! - `K1, K2, K3, ikmE = HKDF-Expand(rs, "MM1-RS-K1" / "-K2" / "-K3" / "-EPH")`
//! - `kwk = HKDF(salt = msg_id, ikm = K1 ‖ K2 [‖ K3], info = "MM1-KW" ‖ m)`
//! - `kw = ChaCha20-Poly1305(kwk, 0^12, aad = "MM1-KW" ‖ msg_id ‖ m, CEK)`
//! - `(enc1, ct1) = HPKE-Seal(MEK, "MM1-WRAP1" ‖ mesh ‖ m ‖ msg_id, "", K1)`
//!   with the ephemeral key `DeriveKeyPair(ikmE)`
//! - `h2 = SHA-256("MM1-K2" ‖ K2)`, `h3 = SHA-256("MM1-K3" ‖ K3)`
//! - `wrap_hash = SHA-256(enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])`
//!
//! Whoever holds `rs`, the CEK and the MEK public key recomputes all of it
//! byte for byte, which is what the evidence checker does.

use mm_core::MessageId;
use mm_core::ids::{MailboxId, MeshId, sha256};
use mm_core::types::Sealed;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke::{self, N_ENC, N_TAG, aead_open, aead_seal};
use crate::info;
use crate::kdf;
use crate::kem::{KemPublicKey, KemSecretKey};

/// Length of `kw`: a 32-byte CEK and the tag.
pub const KW_LEN: usize = 48;
/// Length of `ct1`: K1 and the tag.
pub const CT1_LEN: usize = 32 + N_TAG;

/// A 32-byte secret that is wiped on drop.
pub type Secret32 = Zeroizing<[u8; 32]>;

/// `rs` for one recipient mailbox.
pub fn recipient_seed(wrap_seed: &[u8; 32], msg_id: &MessageId, mailbox: &MailboxId) -> Secret32 {
    kdf::hkdf::<32>(&msg_id.0, &[wrap_seed], &[b"MM1-RS", &mailbox.0])
}

/// The keys one recipient's `rs` yields.
pub struct RecipientKeys {
    pub k1: Secret32,
    pub k2: Secret32,
    /// Only when certified read is requested.
    pub k3: Option<Secret32>,
    ikm_e: Secret32,
}

impl std::fmt::Debug for RecipientKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientKeys(..)")
    }
}

impl RecipientKeys {
    pub fn derive(rs: &[u8; 32], certified: bool) -> Self {
        Self {
            k1: kdf::expand::<32>(rs, &[b"MM1-RS-K1"]),
            k2: kdf::expand::<32>(rs, &[b"MM1-RS-K2"]),
            k3: certified.then(|| kdf::expand::<32>(rs, &[b"MM1-RS-K3"])),
            ikm_e: kdf::expand::<32>(rs, &[b"MM1-RS-EPH"]),
        }
    }
}

/// `kwk` from the key halves.
pub fn kw_key(
    msg_id: &MessageId,
    mailbox: &MailboxId,
    k1: &[u8; 32],
    k2: &[u8; 32],
    k3: Option<&[u8; 32]>,
) -> Secret32 {
    let k3: &[u8] = k3.map_or(&[], |k| k.as_slice());
    kdf::hkdf::<32>(&msg_id.0, &[k1, k2, k3], &[b"MM1-KW", &mailbox.0])
}

fn kw_aad(msg_id: &MessageId, mailbox: &MailboxId) -> Vec<u8> {
    [b"MM1-KW".as_slice(), &msg_id.0, &mailbox.0].concat()
}

/// `kw`: the CEK under `kwk`.
pub fn seal_kw(
    kwk: &[u8; 32],
    msg_id: &MessageId,
    mailbox: &MailboxId,
    cek: &[u8; 32],
) -> Result<[u8; KW_LEN], CryptoError> {
    let ct = aead_seal(kwk, &[0; 12], &kw_aad(msg_id, mailbox), cek)?;
    ct.try_into().map_err(|_| CryptoError::Invalid("kw length"))
}

/// The CEK from `kw`.
pub fn open_kw(
    kwk: &[u8; 32],
    msg_id: &MessageId,
    mailbox: &MailboxId,
    kw: &[u8; KW_LEN],
) -> Result<Secret32, CryptoError> {
    let pt = aead_open(kwk, &[0; 12], &kw_aad(msg_id, mailbox), kw)?;
    let mut cek = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(CryptoError::DecryptFailed);
    }
    cek.copy_from_slice(&pt);
    Ok(cek)
}

/// `h2 = SHA-256("MM1-K2" ‖ K2)`.
pub fn h2(k2: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"MM1-K2", k2])
}

/// `h3 = SHA-256("MM1-K3" ‖ K3)`.
pub fn h3(k3: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"MM1-K3", k3])
}

/// `wrap_hash = SHA-256(enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])`. Every part has a
/// fixed length in suite 1, so the concatenation is unambiguous; callers
/// check the lengths of `enc1` and `ct1` first (see [`check_wrap_lengths`]).
pub fn wrap_hash(
    enc1: &[u8],
    ct1: &[u8],
    kw: &[u8; KW_LEN],
    h2: &[u8; 32],
    h3: Option<&[u8; 32]>,
) -> [u8; 32] {
    let h3: &[u8] = h3.map_or(&[], |h| h.as_slice());
    sha256(&[enc1, ct1, kw, h2, h3])
}

/// Suite-1 lengths of `enc1` and `ct1`.
pub fn check_wrap_lengths(enc1: &[u8], ct1: &[u8]) -> Result<(), CryptoError> {
    if enc1.len() != N_ENC || ct1.len() != CT1_LEN {
        return Err(CryptoError::Invalid("wrap length"));
    }
    Ok(())
}

/// One recipient's wrap, as the sender seals it or a verifier recomputes it.
pub struct Wrap {
    pub enc1: Vec<u8>,
    pub ct1: Vec<u8>,
    pub kw: [u8; KW_LEN],
    pub k2: Secret32,
    pub k3: Option<Secret32>,
}

impl std::fmt::Debug for Wrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wrap")
            .field("wrap_hash", &hex_short(&self.wrap_hash()))
            .finish_non_exhaustive()
    }
}

fn hex_short(b: &[u8; 32]) -> String {
    b[..6].iter().map(|x| format!("{x:02x}")).collect()
}

impl Wrap {
    pub fn h2(&self) -> [u8; 32] {
        h2(&self.k2)
    }

    pub fn h3(&self) -> Option<[u8; 32]> {
        self.k3.as_ref().map(|k| h3(k))
    }

    /// The wrap hash the destination node will compute for this wrap.
    pub fn wrap_hash(&self) -> [u8; 32] {
        wrap_hash(
            &self.enc1,
            &self.ct1,
            &self.kw,
            &self.h2(),
            self.h3().as_ref(),
        )
    }
}

/// Seals one recipient's wrap from its `rs` (§11.3 step 5).
pub fn seal_wrap(
    rs: &[u8; 32],
    certified: bool,
    cek: &[u8; 32],
    mesh: &MeshId,
    mailbox: &MailboxId,
    msg_id: &MessageId,
    mek: &KemPublicKey,
) -> Result<Wrap, CryptoError> {
    let keys = RecipientKeys::derive(rs, certified);
    let kwk = kw_key(msg_id, mailbox, &keys.k1, &keys.k2, keys.k3.as_deref());
    let kw = seal_kw(&kwk, msg_id, mailbox, cek)?;
    let sealed = hpke::seal_derived(
        mek,
        &info::wrap1(mesh, mailbox, msg_id),
        b"",
        keys.k1.as_ref(),
        keys.ikm_e.as_ref(),
    )?;
    Ok(Wrap {
        enc1: sealed.enc,
        ct1: sealed.ct,
        kw,
        k2: keys.k2,
        k3: keys.k3,
    })
}

/// `K1 = HPKE-Open(MEK, enc1, ct1)` (§11.4 device check 1).
pub fn open_k1(
    mek: &KemSecretKey,
    mesh: &MeshId,
    mailbox: &MailboxId,
    msg_id: &MessageId,
    enc1: &[u8],
    ct1: &[u8],
) -> Result<Secret32, CryptoError> {
    let sealed = Sealed {
        enc: enc1.to_vec(),
        ct: ct1.to_vec(),
    };
    let pt = hpke::open(mek, &sealed, &info::wrap1(mesh, mailbox, msg_id), b"")?;
    let mut k1 = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(CryptoError::DecryptFailed);
    }
    k1.copy_from_slice(&pt);
    Ok(k1)
}

/// Constant-time equality of two 32-byte values.
pub fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::{SecureRng, SeededRng};

    #[test]
    fn wrap_round_trip_and_binding() {
        let mut rng = SeededRng::from_u64(1);
        let mek = KemSecretKey::generate(&mut rng);
        let (mesh, mb, mid) = (MeshId([1; 32]), MailboxId([2; 16]), MessageId([3; 32]));
        let rs = recipient_seed(&[4; 32], &mid, &mb);
        let cek: [u8; 32] = rng.bytes();
        for certified in [false, true] {
            let w = seal_wrap(&rs, certified, &cek, &mesh, &mb, &mid, &mek.public_key()).unwrap();
            check_wrap_lengths(&w.enc1, &w.ct1).unwrap();
            assert_eq!(w.h3().is_some(), certified);
            // Deterministic: the verifier recomputes the same bytes.
            let again =
                seal_wrap(&rs, certified, &cek, &mesh, &mb, &mid, &mek.public_key()).unwrap();
            assert_eq!(w.wrap_hash(), again.wrap_hash());
            assert_eq!((&w.enc1, &w.ct1, w.kw), (&again.enc1, &again.ct1, again.kw));
            // The recipient opens it.
            let k1 = open_k1(&mek, &mesh, &mb, &mid, &w.enc1, &w.ct1).unwrap();
            let kwk = kw_key(&mid, &mb, &k1, &w.k2, w.k3.as_deref());
            assert_eq!(*open_kw(&kwk, &mid, &mb, &w.kw).unwrap(), cek);
            // A different K2 does not open kw and changes the wrap hash.
            let junk = [0xee; 32];
            let kwk = kw_key(&mid, &mb, &k1, &junk, w.k3.as_deref());
            assert_eq!(
                open_kw(&kwk, &mid, &mb, &w.kw),
                Err(CryptoError::DecryptFailed)
            );
            assert_ne!(
                wrap_hash(&w.enc1, &w.ct1, &w.kw, &h2(&junk), w.h3().as_ref()),
                w.wrap_hash()
            );
        }
        // Each mailbox gets its own seed.
        assert_ne!(*rs, *recipient_seed(&[4; 32], &mid, &MailboxId([9; 16])));
        // Another mailbox cannot open this mailbox's wrap.
        let w = seal_wrap(&rs, false, &cek, &mesh, &mb, &mid, &mek.public_key()).unwrap();
        assert!(open_k1(&mek, &mesh, &MailboxId([9; 16]), &mid, &w.enc1, &w.ct1).is_err());
    }
}
