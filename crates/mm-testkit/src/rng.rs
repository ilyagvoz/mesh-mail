//! A small, dependency-free, seedable random number generator.
//!
//! Fault decisions must replay exactly from a seed, on every platform and
//! across dependency upgrades, so the generator is spelled out here instead of
//! borrowed from a crate whose algorithm could change: SplitMix64 to expand
//! seeds, xoshiro256** for the stream.

/// Seed for a whole test run. Every link, schedule and node derives its own
/// stream from it, so one number replays the run's fault decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Seed(pub u64);

/// Environment variable that overrides the seed of every [`crate::Mesh`] and
/// [`crate::FaultNet`] built without an explicit one.
pub const SEED_ENV: &str = "MM_TEST_SEED";

/// The seed used when neither code nor environment picks one.
pub const DEFAULT_SEED: u64 = 0x6d65_7368_6d61_696c; // "meshmail"

impl Seed {
    /// The seed from `MM_TEST_SEED` (decimal, or hex with a `0x` prefix), or
    /// `default` when it is unset or unreadable.
    pub fn from_env_or(default: u64) -> Self {
        std::env::var(SEED_ENV)
            .ok()
            .and_then(|v| parse_seed(&v))
            .map_or(Self(default), Self)
    }

    /// A fresh seed from the clock, for tests that want to explore. Print it:
    /// the run replays with `MM_TEST_SEED=<seed>`.
    pub fn random() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Self(splitmix64(&mut (nanos ^ u64::from(std::process::id()))))
    }

    /// A seed for one named part of the run (a link, a schedule, a node).
    /// Stable across runs, platforms and Rust versions.
    pub fn derive(self, parts: &[&str]) -> u64 {
        let mut h = self.0 ^ 0x9e37_79b9_7f4a_7c15;
        for part in parts {
            h ^= fnv1a(part.as_bytes());
            h = splitmix64(&mut h);
        }
        h
    }
}

impl Default for Seed {
    fn default() -> Self {
        Self::from_env_or(DEFAULT_SEED)
    }
}

impl std::fmt::Display for Seed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn parse_seed(v: &str) -> Option<u64> {
    let v = v.trim();
    match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => v.parse().ok(),
    }
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// xoshiro256** generator.
#[derive(Clone, Debug)]
pub struct Rng {
    s: [u64; 4],
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let s = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        Self { s }
    }

    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    /// Uniform in `[0, 1)`.
    pub fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_stream_and_parts_differ() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let seed = Seed(1);
        assert_eq!(seed.derive(&["a", "b"]), seed.derive(&["a", "b"]));
        assert_ne!(seed.derive(&["a", "b"]), seed.derive(&["b", "a"]));
        assert_ne!(seed.derive(&["a", "b"]), Seed(2).derive(&["a", "b"]));
    }

    #[test]
    fn known_first_values_never_change() {
        // Pinned so a refactor can't silently change every replayed run.
        let mut r = Rng::new(0);
        let first: Vec<u64> = (0..3).map(|_| r.next_u64()).collect();
        assert_eq!(
            first,
            vec![
                11091344671253066420,
                13793997310169335082,
                1900383378846508768
            ]
        );
    }

    #[test]
    fn floats_are_in_unit_interval() {
        let mut r = Rng::new(42);
        let mean: f64 = (0..10_000).map(|_| r.next_f64()).sum::<f64>() / 10_000.0;
        assert!((0.48..0.52).contains(&mean), "{mean}");
    }

    #[test]
    fn parses_decimal_and_hex() {
        assert_eq!(parse_seed("42"), Some(42));
        assert_eq!(parse_seed(" 0x2A "), Some(42));
        assert_eq!(parse_seed("nope"), None);
    }
}
