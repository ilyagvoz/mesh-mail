//! Per-recipient key wrapping from the wrap seed (design v1.4 §11.3 step 5,
//! §11.4), the wrap hash that binds the MEK label and the escrowed halves,
//! and the commitments over sealed lists (§11.3 steps 6 and 9).
//!
//! For recipient mailbox `m` of home node `n` and message `msg_id`:
//!
//! - `rs = HKDF(salt = msg_id, ikm = wrap_seed, info = "MM1-RS" ‖ m)` in
//!   suite 1, and `info = "MM1-RS" ‖ n ‖ m` in suite 2 (§11.3 step 5's open
//!   item, fixed for suite 2 only so that suite-1 bytes do not move:
//!   mailbox ids are unique only per node, and two namesake recipients
//!   must not share `rs`, and so `eseed`, across two keys)
//! - `K1, K2, K3, ikmE = HKDF-Expand(rs, "MM1-RS-K1" / "-K2" / "-K3" / "-EPH")`
//! - `kwk = HKDF(salt = msg_id, ikm = K1 ‖ K2 [‖ K3], info = "MM1-KW" ‖ m)`
//! - `kw = ChaCha20-Poly1305(kwk, 0^12, aad = "MM1-KW" ‖ msg_id ‖ m, CEK)`
//! - `(enc1, ct1) = HPKE-Seal(MEK, "MM1-WRAP1" ‖ mesh ‖ m ‖ msg_id, "", K1)`
//!   with the ephemeral key `DeriveKeyPair(ikmE)` in suite 1, and the
//!   encapsulation randomness `eseed` of `ikmE` in suite 2 (row 24)
//! - `h2 = SHA-256("MM1-K2" ‖ K2)`, `h3 = SHA-256("MM1-K3" ‖ K3)`
//! - `wrap_hash = SHA-256(mek ‖ enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])`, `mek` the key
//!   id of the MEK public key K1 was sealed to
//!
//! Whoever holds `rs`, the CEK and the MEK public key recomputes all of it
//! byte for byte, which is what the evidence checker does.
//!
//! Per sealed list `j`, with `whs_j` its entries' wrap hashes sorted:
//!
//! - `wraps_j = SHA-256("MM1-WRAPS" ‖ 0x00 ‖ whs_j[0] ‖ whs_j[1] ‖ …)`
//! - `lh_j = SHA-256("MM1-LIST" ‖ 0x00 ‖ dest ‖ u32_be(release_epoch) ‖
//!   u32_be(suite) ‖ wraps_j ‖ enc_j ‖ ct_j)`
//! - Submit key 24: `lists = SHA-256("MM1-LISTS" ‖ 0x00 ‖ lh_1 ‖ lh_2 ‖ …)`

use mm_core::MessageId;
use mm_core::ids::{Kid, MailboxId, MeshId, NodeId, sha256};
use mm_core::types::{Envelope, Sealed, SubmissionDest};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::hpke::{N_ENC, N_TAG, aead_open, aead_seal};
use crate::info;
use crate::kdf;
use crate::kem::{KemPublic, KemSecret};
use crate::suite::{self, Suite};

/// Length of `kw`: a 32-byte CEK and the tag.
pub const KW_LEN: usize = 48;
/// Length of `ct1`: K1 and the tag.
pub const CT1_LEN: usize = 32 + N_TAG;

/// A 32-byte secret that is wiped on drop.
pub type Secret32 = Zeroizing<[u8; 32]>;

/// `rs` for one recipient mailbox, in suite 1.
pub fn recipient_seed(wrap_seed: &[u8; 32], msg_id: &MessageId, mailbox: &MailboxId) -> Secret32 {
    kdf::hkdf::<32>(&msg_id.0, &[wrap_seed], &[b"MM1-RS", &mailbox.0])
}

/// `rs` for one recipient, of mailbox `mailbox` on home node `home`, in the
/// suite of the MEK its wrap is sealed to: in suite 1 exactly
/// [`recipient_seed`], which binds only the mailbox; in suite 2 the info
/// also binds the home node, `"MM1-RS" ‖ home ‖ mailbox` (§11.3 step
/// 5's open item), so that two namesake recipients on different nodes get different
/// `rs`, K1, K2, K3 and `eseed`.
#[cfg_attr(not(feature = "suite2"), allow(unused_variables))]
pub fn recipient_seed_in(
    suite: Suite,
    wrap_seed: &[u8; 32],
    msg_id: &MessageId,
    home: &NodeId,
    mailbox: &MailboxId,
) -> Secret32 {
    match suite {
        Suite::One => recipient_seed(wrap_seed, msg_id, mailbox),
        #[cfg(feature = "suite2")]
        Suite::Two => kdf::hkdf::<32>(&msg_id.0, &[wrap_seed], &[b"MM1-RS", &home.0, &mailbox.0]),
    }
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

/// `wrap_hash = SHA-256(mek ‖ enc1 ‖ ct1 ‖ kw ‖ h2 [‖ h3])` (design v1.3
/// §11.4 step 3). Every part has a fixed length in each suite, and `enc1`
/// alone differs between suites (32 bytes in suite 1, 1120 in suite 2), so
/// the concatenation is unambiguous; callers check the lengths of `enc1`
/// and `ct1` first (see [`check_wrap_lengths_any`]).
pub fn wrap_hash(
    mek: &Kid,
    enc1: &[u8],
    ct1: &[u8],
    kw: &[u8; KW_LEN],
    h2: &[u8; 32],
    h3: Option<&[u8; 32]>,
) -> [u8; 32] {
    let h3: &[u8] = h3.map_or(&[], |h| h.as_slice());
    sha256(&[&mek.0, enc1, ct1, kw, h2, h3])
}

/// A list's wrap commitment, `SHA-256("MM1-WRAPS" ‖ 0x00 ‖ whs…)` over its
/// entries' wrap hashes in ascending byte order (§11.3 step 6). The
/// hashes may come in any order; they are sorted here.
pub fn wraps_commitment(wrap_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut sorted = wrap_hashes.to_vec();
    sorted.sort_unstable();
    let mut parts: Vec<&[u8]> = vec![b"MM1-WRAPS\0"];
    parts.extend(sorted.iter().map(<[u8; 32]>::as_slice));
    sha256(&parts)
}

/// Whether `wrap_hashes` is strictly ascending, as a committed list is
/// carried (Submission key 5, evidence key 10).
pub fn is_sorted_strictly(wrap_hashes: &[[u8; 32]]) -> bool {
    wrap_hashes.windows(2).all(|w| w[0] < w[1])
}

/// A sealed list's hash `lh` (§11.3 step 6). `enc` must have the suite's
/// fixed length, which keeps the concatenation unambiguous; epoch and suite
/// must fit 32 bits.
pub fn list_hash(
    dest: &NodeId,
    release_epoch: u64,
    suite_code: u64,
    wraps: &[u8; 32],
    sealed: &Sealed,
) -> Result<[u8; 32], CryptoError> {
    if suite::enc_len_of(suite_code) != Some(sealed.enc.len()) {
        return Err(CryptoError::Invalid(
            "a sealed list's enc does not have its suite's length",
        ));
    }
    let suite32 = u32::try_from(suite_code)
        .map(u32::to_be_bytes)
        .map_err(|_| CryptoError::Invalid("suite does not fit in 32 bits"))?;
    Ok(sha256(&[
        b"MM1-LIST\0",
        &dest.0,
        &info::epoch32(release_epoch)?,
        &suite32,
        wraps,
        &sealed.enc,
        &sealed.ct,
    ]))
}

/// The list hash of one Submission destination entry.
pub fn dest_list_hash(d: &SubmissionDest) -> Result<[u8; 32], CryptoError> {
    list_hash(&d.node, d.release_epoch, d.suite, &d.wraps, &d.rcpts_sealed)
}

/// The list hash of an Envelope, from its `dest`, `release_epoch`,
/// `suite`, `wraps` and `rcpts_sealed` (§11.7 origin check).
pub fn envelope_list_hash(e: &Envelope) -> Result<[u8; 32], CryptoError> {
    list_hash(&e.dest, e.release_epoch, e.suite, &e.wraps, &e.rcpts_sealed)
}

/// Submit key 24: `SHA-256("MM1-LISTS" ‖ 0x00 ‖ lh_1 ‖ lh_2 ‖ …)`, in the
/// order of Submission key 4.
pub fn lists_hash(list_hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = vec![b"MM1-LISTS\0"];
    parts.extend(list_hashes.iter().map(<[u8; 32]>::as_slice));
    sha256(&parts)
}

/// Suite-1 lengths of `enc1` and `ct1`.
pub fn check_wrap_lengths(enc1: &[u8], ct1: &[u8]) -> Result<(), CryptoError> {
    if enc1.len() != N_ENC || ct1.len() != CT1_LEN {
        return Err(CryptoError::Invalid("wrap length"));
    }
    Ok(())
}

/// `suite`'s lengths of `enc1` and `ct1`: `ct1` is K1 and the tag in every
/// suite, `enc1` the suite's `Nenc`.
pub fn check_wrap_lengths_in(suite: Suite, enc1: &[u8], ct1: &[u8]) -> Result<(), CryptoError> {
    if enc1.len() != suite.enc_len() || ct1.len() != CT1_LEN {
        return Err(CryptoError::Invalid("wrap length"));
    }
    Ok(())
}

/// The lengths of `enc1` and `ct1` of some suite this build can seal to,
/// and that suite: in a build without suite 2, exactly
/// [`check_wrap_lengths`]. A wrap's suite is not on the wire, but each
/// suite's `enc1` has its own length, so the lengths tell it.
pub fn check_wrap_lengths_any(enc1: &[u8], ct1: &[u8]) -> Result<Suite, CryptoError> {
    #[cfg(feature = "suite2")]
    if check_wrap_lengths_in(Suite::Two, enc1, ct1).is_ok() {
        return Ok(Suite::Two);
    }
    check_wrap_lengths(enc1, ct1).map(|()| Suite::One)
}

/// One recipient's wrap, as the sender seals it or a verifier recomputes it.
pub struct Wrap {
    /// The key id of the MEK public key K1 was sealed to.
    pub mek: Kid,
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
            &self.mek,
            &self.enc1,
            &self.ct1,
            &self.kw,
            &self.h2(),
            self.h3().as_ref(),
        )
    }
}

/// Seals one recipient's wrap from its `rs` (§11.3 step 5), to a MEK of
/// any suite this build has: the K1 Seal is the suite's derived Seal of
/// `ikmE` (`DeriveKeyPair(ikmE)` in suite 1, `eseed` in suite 2), so the
/// wrap is the same bytes whoever recomputes it.
pub fn seal_wrap(
    rs: &[u8; 32],
    certified: bool,
    cek: &[u8; 32],
    mesh: &MeshId,
    mailbox: &MailboxId,
    msg_id: &MessageId,
    mek: &impl KemPublic,
) -> Result<Wrap, CryptoError> {
    let keys = RecipientKeys::derive(rs, certified);
    let kwk = kw_key(msg_id, mailbox, &keys.k1, &keys.k2, keys.k3.as_deref());
    let kw = seal_kw(&kwk, msg_id, mailbox, cek)?;
    let sealed = mek.seal_derived(
        &info::wrap1(mesh, mailbox, msg_id),
        b"",
        keys.k1.as_ref(),
        keys.ikm_e.as_ref(),
    )?;
    Ok(Wrap {
        mek: mek.kid(),
        enc1: sealed.enc,
        ct1: sealed.ct,
        kw,
        k2: keys.k2,
        k3: keys.k3,
    })
}

/// `K1 = HPKE-Open(MEK, enc1, ct1)` (§11.4 device check 1), with a MEK of
/// any suite this build has. Every failure, the suite-2
/// [`CryptoError::NonContributory`] of a crafted `enc1` included, is a K1
/// that does not open: the device's code 2.
pub fn open_k1(
    mek: &impl KemSecret,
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
    let pt = mek.open(&sealed, &info::wrap1(mesh, mailbox, msg_id), b"")?;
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
    use crate::kem::KemSecretKey;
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
                wrap_hash(&w.mek, &w.enc1, &w.ct1, &w.kw, &h2(&junk), w.h3().as_ref()),
                w.wrap_hash()
            );
            // The MEK label is bound: another key id changes the hash.
            assert_ne!(
                wrap_hash(
                    &Kid([7; 32]),
                    &w.enc1,
                    &w.ct1,
                    &w.kw,
                    &w.h2(),
                    w.h3().as_ref()
                ),
                w.wrap_hash()
            );
            assert_eq!(w.mek, mek.public_key().kid());
        }
        // Each mailbox gets its own seed.
        assert_ne!(*rs, *recipient_seed(&[4; 32], &mid, &MailboxId([9; 16])));
        // Another mailbox cannot open this mailbox's wrap.
        let w = seal_wrap(&rs, false, &cek, &mesh, &mb, &mid, &mek.public_key()).unwrap();
        assert!(open_k1(&mek, &mesh, &MailboxId([9; 16]), &mid, &w.enc1, &w.ct1).is_err());
    }

    #[test]
    fn commitments_are_as_specified() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        // Sorted before hashing, so the order given does not matter.
        assert_eq!(wraps_commitment(&[b, a]), wraps_commitment(&[a, b]));
        let mut input = b"MM1-WRAPS\0".to_vec();
        input.extend_from_slice(&a);
        input.extend_from_slice(&b);
        assert_eq!(wraps_commitment(&[b, a]), sha256(&[&input]));
        assert!(is_sorted_strictly(&[a, b]));
        assert!(!is_sorted_strictly(&[b, a]));
        assert!(!is_sorted_strictly(&[a, a]));

        let sealed = Sealed {
            enc: vec![3; 32],
            ct: vec![4; 40],
        };
        let dest = Kid([5; 32]);
        let lh = list_hash(&dest, 0x0102_0304, 1, &a, &sealed).unwrap();
        let mut input = b"MM1-LIST\0".to_vec();
        input.extend_from_slice(&dest.0);
        input.extend_from_slice(&[1, 2, 3, 4, 0, 0, 0, 1]);
        input.extend_from_slice(&a);
        input.extend_from_slice(&[3; 32]);
        input.extend_from_slice(&[4; 40]);
        assert_eq!(lh, sha256(&[&input]));
        // enc must have the suite's length; epoch and suite fit 32 bits.
        assert!(list_hash(&dest, 1, 2, &a, &sealed).is_err());
        assert!(list_hash(&dest, 1, 9, &a, &sealed).is_err());
        assert!(list_hash(&dest, 1 << 32, 1, &a, &sealed).is_err());
        let mut input = b"MM1-LISTS\0".to_vec();
        input.extend_from_slice(&lh);
        input.extend_from_slice(&b);
        assert_eq!(lists_hash(&[lh, b]), sha256(&[&input]));
        assert_ne!(lists_hash(&[lh, b]), lists_hash(&[b, lh]));
    }
}
