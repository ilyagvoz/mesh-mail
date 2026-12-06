//! Randomness. Every component takes its random source as a parameter
//! (design §19.1), so tests and the simulator can run deterministically.
//! Production code passes [`OsRng`].

#[cfg(any(test, feature = "test-rng"))]
use sha2::{Digest, Sha256};
#[cfg(any(test, feature = "test-rng"))]
use zeroize::Zeroize;

/// A source of cryptographically secure random bytes.
pub trait SecureRng {
    /// Fills `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]);

    /// `N` random bytes.
    fn bytes<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

impl<R: SecureRng + ?Sized> SecureRng for &mut R {
    fn fill(&mut self, dest: &mut [u8]) {
        (**self).fill(dest);
    }
}

/// The operating system's CSPRNG (`getrandom`), the only source keys and
/// nonces may come from in production (design §4.1).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRng;

impl SecureRng for OsRng {
    fn fill(&mut self, dest: &mut [u8]) {
        // An OS that cannot produce randomness cannot run this protocol
        // safely; there is no sound fallback.
        if let Err(e) = getrandom::fill(dest) {
            panic!("the operating system's random number generator failed: {e}");
        }
    }
}

/// A deterministic generator for tests, simulations and fixed vectors:
/// block `i` is `SHA-256("MM1-TEST-RNG" ‖ seed ‖ u64_be(i))`.
///
/// Its output is predictable from the seed. Never use it for real keys: it
/// exists only in test builds and with the `test-rng` feature, so a
/// production build cannot name it.
#[cfg(any(test, feature = "test-rng"))]
#[derive(Clone)]
pub struct SeededRng {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 32],
    used: usize,
}

#[cfg(any(test, feature = "test-rng"))]
impl std::fmt::Debug for SeededRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeededRng")
            .field("counter", &self.counter)
            .finish()
    }
}

#[cfg(any(test, feature = "test-rng"))]
impl SeededRng {
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0; 32],
            used: 32,
        }
    }

    /// A generator seeded from a small number, for tests.
    pub fn from_u64(seed: u64) -> Self {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_be_bytes());
        Self::new(s)
    }
}

#[cfg(any(test, feature = "test-rng"))]
impl Drop for SeededRng {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.buf.zeroize();
    }
}

#[cfg(any(test, feature = "test-rng"))]
impl SecureRng for SeededRng {
    fn fill(&mut self, dest: &mut [u8]) {
        for byte in dest.iter_mut() {
            if self.used == self.buf.len() {
                let mut h = Sha256::new();
                h.update(b"MM1-TEST-RNG");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_rng_is_deterministic_and_seed_dependent() {
        let a: [u8; 70] = SeededRng::from_u64(1).bytes();
        let b: [u8; 70] = SeededRng::from_u64(1).bytes();
        let c: [u8; 70] = SeededRng::from_u64(2).bytes();
        assert_eq!(a, b);
        assert_ne!(a, c);
        // Drawing in pieces gives the same stream.
        let mut r = SeededRng::from_u64(1);
        let mut pieces = [0u8; 70];
        r.fill(&mut pieces[..5]);
        r.fill(&mut pieces[5..40]);
        r.fill(&mut pieces[40..]);
        assert_eq!(pieces, a);
    }

    #[test]
    fn os_rng_produces_distinct_output() {
        let a: [u8; 32] = OsRng.bytes();
        let b: [u8; 32] = OsRng.bytes();
        assert_ne!(a, b);
    }
}
