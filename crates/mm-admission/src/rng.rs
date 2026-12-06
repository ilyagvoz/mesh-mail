//! Randomness behind one trait, so tests are deterministic (design §19.1).

use std::convert::Infallible;
use std::fmt;

use sha2::{Digest, Sha256};

/// A source of random bytes. Production code uses [`OsRng`].
pub trait Rng: Send {
    fn fill(&mut self, out: &mut [u8]);

    fn array<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }

    /// A uniform value in `lo..=hi`.
    fn range(&mut self, lo: u64, hi: u64) -> u64
    where
        Self: Sized,
    {
        debug_assert!(lo <= hi);
        let span = hi - lo + 1;
        let mut b = [0u8; 8];
        self.fill(&mut b);
        // The bias of a 64-bit modulus over spans this small is negligible.
        lo + u64::from_le_bytes(b) % span
    }
}

/// The operating system's CSPRNG.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRng;

impl Rng for OsRng {
    fn fill(&mut self, out: &mut [u8]) {
        if let Err(e) = getrandom::fill(out) {
            // No randomness means no keys and no nonces: stopping is the
            // only safe answer.
            panic!("the OS random number generator failed: {e}");
        }
    }
}

/// TEST ONLY: a deterministic generator (SHA-256 in counter mode over a
/// seed), so a seeded run founds the same mesh every time. Never use it for
/// real keys.
#[derive(Clone)]
pub struct SeededRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    used: usize,
}

impl fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeededRng").finish_non_exhaustive()
    }
}

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self::from_bytes(&seed.to_be_bytes())
    }

    pub fn from_bytes(seed: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"MM1-TEST-RNG\0");
        h.update(seed);
        Self {
            seed: h.finalize().into(),
            counter: 0,
            buf: [0; 32],
            used: 32,
        }
    }
}

impl Rng for SeededRng {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            if self.used == 32 {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_be_bytes());
                self.buf = h.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.buf[self.used];
            self.used += 1;
        }
    }
}

/// Adapts an [`Rng`] to `rand_core` 0.10, which the `hpke` crate takes.
pub(crate) struct Rc10<'a>(pub &'a mut dyn Rng);

impl hpke::rand_core::TryRng for Rc10<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for Rc10<'_> {}

/// Adapts an [`Rng`] to `rand_core` 0.6, which `frost-ed25519` takes.
pub(crate) struct Rc06<'a>(pub &'a mut dyn Rng);

impl frost_ed25519::rand_core::RngCore for Rc06<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.fill(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.fill(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.0.fill(dst);
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), frost_ed25519::rand_core::Error> {
        self.0.fill(dst);
        Ok(())
    }
}

impl frost_ed25519::rand_core::CryptoRng for Rc06<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_is_deterministic_and_seed_dependent() {
        let a: [u8; 40] = SeededRng::new(1).array();
        let b: [u8; 40] = SeededRng::new(1).array();
        let c: [u8; 40] = SeededRng::new(2).array();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn range_stays_in_bounds() {
        let mut r = SeededRng::new(3);
        for _ in 0..1000 {
            let v = r.range(200, 800);
            assert!((200..=800).contains(&v));
        }
    }
}
