//! The mesh root as a FROST threshold key (design §0 item 4, §6.3).
//!
//! The stewards hold shares of one Ed25519 key, `t` of `n` (the owner's
//! default: 3 of 5). Any `t` of them sign a root statement together; the
//! result is an ordinary Ed25519 signature (RFC 9591 §1), and it is checked
//! with strict verification before it is used (§6.3.2), so a misbehaving
//! steward cannot slip a signature past the nodes' strict rule.
//!
//! Key generation: [`ThresholdRoot::dkg`] runs the FROST DKG (no party ever
//! holds the whole key) in one process, for tools and tests; the real
//! ceremony runs the same rounds by files between stewards (§6.3.1).
//! [`ThresholdRoot::trusted_dealer`] is allowed only for test meshes.

use std::collections::BTreeMap;
use std::fmt;

use frost::Identifier;
use frost::keys::{KeyPackage, PublicKeyPackage};
use frost_ed25519 as frost;

use crate::error::{Error, Result};
use crate::rng::{OsRng, Rc06, Rng};
use crate::sig::{PublicKey, Signer};

/// The stewards' shares of the mesh root.
pub struct ThresholdRoot {
    threshold: u16,
    shares: BTreeMap<Identifier, KeyPackage>,
    public: PublicKeyPackage,
    pk: PublicKey,
}

impl fmt::Debug for ThresholdRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ThresholdRoot({} of {}, {})",
            self.threshold,
            self.shares.len(),
            self.pk.kid()
        )
    }
}

fn frost_err(e: impl fmt::Debug) -> Error {
    let _ = e;
    Error::Crypto("FROST")
}

impl ThresholdRoot {
    /// TEST MESHES ONLY: one party generates the key and splits it.
    pub fn trusted_dealer(n: u16, t: u16, rng: &mut dyn Rng) -> Result<Self> {
        let (shares, public) = frost::keys::generate_with_dealer(
            n,
            t,
            frost::keys::IdentifierList::Default,
            Rc06(rng),
        )
        .map_err(frost_err)?;
        let shares = shares
            .into_iter()
            .map(|(id, s)| KeyPackage::try_from(s).map(|k| (id, k)))
            .collect::<std::result::Result<_, _>>()
            .map_err(frost_err)?;
        Self::assemble(t, shares, public)
    }

    /// The three-round FROST DKG among `n` stewards, run in one process.
    pub fn dkg(n: u16, t: u16, rng: &mut dyn Rng) -> Result<Self> {
        let ids: Vec<Identifier> = (1..=n)
            .map(|i| Identifier::try_from(i).map_err(frost_err))
            .collect::<Result<_>>()?;
        let mut r1_secret = BTreeMap::new();
        let mut r1_pub = BTreeMap::new();
        for id in &ids {
            let (s, p) = frost::keys::dkg::part1(*id, n, t, Rc06(rng)).map_err(frost_err)?;
            r1_secret.insert(*id, s);
            r1_pub.insert(*id, p);
        }
        let mut r2_secret = BTreeMap::new();
        let mut r2_out: BTreeMap<Identifier, BTreeMap<Identifier, _>> = BTreeMap::new();
        for id in &ids {
            let others: BTreeMap<_, _> = r1_pub
                .iter()
                .filter(|(k, _)| *k != id)
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            let secret = r1_secret.remove(id).ok_or(Error::Crypto("FROST"))?;
            let (s, pkgs) = frost::keys::dkg::part2(secret, &others).map_err(frost_err)?;
            r2_secret.insert(*id, s);
            for (to, pkg) in pkgs {
                r2_out.entry(to).or_default().insert(*id, pkg);
            }
        }
        let mut shares = BTreeMap::new();
        let mut public = None;
        for id in &ids {
            let others: BTreeMap<_, _> = r1_pub
                .iter()
                .filter(|(k, _)| *k != id)
                .map(|(k, v)| (*k, v.clone()))
                .collect();
            let received = r2_out.remove(id).unwrap_or_default();
            let (kp, pp) =
                frost::keys::dkg::part3(&r2_secret[id], &others, &received).map_err(frost_err)?;
            shares.insert(*id, kp);
            if public.as_ref().is_some_and(|p: &PublicKeyPackage| p != &pp) {
                return Err(Error::Crypto("stewards disagree on the group key"));
            }
            public = Some(pp);
        }
        Self::assemble(t, shares, public.ok_or(Error::Crypto("FROST"))?)
    }

    fn assemble(
        t: u16,
        shares: BTreeMap<Identifier, KeyPackage>,
        public: PublicKeyPackage,
    ) -> Result<Self> {
        let bytes = public.verifying_key().serialize().map_err(frost_err)?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("FROST key"))?;
        let pk = PublicKey::from_bytes(&arr)?;
        Ok(Self {
            threshold: t,
            shares,
            public,
            pk,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.pk
    }

    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    /// A signer made of the stewards numbered in `stewards` (1-based). Fewer
    /// than the threshold cannot sign.
    pub fn signer(&self, stewards: &[u16]) -> Result<RootSigner<'_>> {
        if stewards.len() < usize::from(self.threshold) {
            return Err(Error::NotAuthorised("fewer stewards than the threshold"));
        }
        let ids = stewards
            .iter()
            .map(|i| Identifier::try_from(*i).map_err(frost_err))
            .collect::<Result<Vec<_>>>()?;
        if ids.iter().any(|id| !self.shares.contains_key(id)) {
            return Err(Error::NotAuthorised("unknown steward"));
        }
        Ok(RootSigner { root: self, ids })
    }

    /// One signing session: round 1 commitments, round 2 shares, aggregate,
    /// then strict verification (§6.3.2). Nonces are fresh from the OS for
    /// every session and live only in memory.
    fn sign_with(&self, ids: &[Identifier], msg: &[u8]) -> Result<[u8; 64]> {
        let mut rng = OsRng;
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for id in ids {
            let (n, c) =
                frost::round1::commit(self.shares[id].signing_share(), &mut Rc06(&mut rng));
            nonces.insert(*id, n);
            commitments.insert(*id, c);
        }
        let package = frost::SigningPackage::new(commitments, msg);
        let mut sig_shares = BTreeMap::new();
        for id in ids {
            let s =
                frost::round2::sign(&package, &nonces[id], &self.shares[id]).map_err(frost_err)?;
            sig_shares.insert(*id, s);
        }
        let sig = frost::aggregate(&package, &sig_shares, &self.public).map_err(frost_err)?;
        let bytes = sig.serialize().map_err(frost_err)?;
        let out: [u8; 64] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("FROST signature"))?;
        self.pk.verify(msg, &out)?;
        Ok(out)
    }
}

/// `t` stewards signing together as the mesh root.
pub struct RootSigner<'a> {
    root: &'a ThresholdRoot,
    ids: Vec<Identifier>,
}

impl fmt::Debug for RootSigner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootSigner({} stewards)", self.ids.len())
    }
}

impl Signer for RootSigner<'_> {
    fn public_key(&self) -> PublicKey {
        self.root.pk
    }

    /// 64 zero bytes on a failed round, which verify under no key; use
    /// [`Signer::try_sign`] to learn why. Statements are signed through
    /// `try_sign`, so a failure never advances a chain.
    fn sign_bytes(&self, msg: &[u8]) -> [u8; 64] {
        self.root.sign_with(&self.ids, msg).unwrap_or([0u8; 64])
    }

    fn try_sign(&self, msg: &[u8]) -> Result<[u8; 64]> {
        self.root.sign_with(&self.ids, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::SeededRng;

    #[test]
    fn three_of_five_signs_and_passes_strict_verification() {
        let root = ThresholdRoot::trusted_dealer(5, 3, &mut SeededRng::new(1)).unwrap();
        for set in [[1u16, 2, 3], [2, 4, 5], [1, 3, 5]] {
            let s = root.signer(&set).unwrap();
            let sig = s.sign_bytes(b"charter");
            root.public_key().verify(b"charter", &sig).unwrap();
        }
        assert!(root.signer(&[1, 2]).is_err());
        assert!(root.signer(&[1, 2, 9]).is_err());
    }

    #[test]
    fn dkg_produces_a_working_group_key() {
        let root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(2)).unwrap();
        let sig = root.signer(&[1, 4, 5]).unwrap().sign_bytes(b"m");
        root.public_key().verify(b"m", &sig).unwrap();
    }
}
