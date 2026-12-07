//! Test doubles for the client's seams, shared by the client's tests, the
//! desktop app's tests and its offline demo.
//!
//! - [`FakeNode`]: an in-memory home node (a whole mesh in one process),
//!   with switches to cut the link, lose replies, compact the log and
//!   simulate recipients' devices.
//! - [`TestCrypto`]: an **insecure** stand-in for `mm-crypto`. It does not
//!   encrypt, and its "signatures" are hashes anyone can compute. It only
//!   mimics the behaviour the client relies on.
//! - [`ManualClock`] and [`SeededRng`]: deterministic time and randomness.

mod fake_node;
mod test_crypto;
mod wire;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub use fake_node::{FakeLink, FakeNode, Fault, Op};
pub use test_crypto::{TEST_CHUNK_SIZE, TestCrypto, TestDirectory};

use crate::clock::{Clock, Rng};

/// A process-wide counter for unique temporary names.
pub fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// A clock that only moves when told to. Clones share the same time.
#[derive(Clone, Debug)]
pub struct ManualClock {
    now: Arc<AtomicU64>,
}

impl ManualClock {
    pub fn new(start_ms: u64) -> Self {
        Self {
            now: Arc::new(AtomicU64::new(start_ms)),
        }
    }

    pub fn advance_ms(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn set_ms(&self, ms: u64) {
        self.now.store(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// SplitMix64: small, fast and deterministic. Not for keys.
#[derive(Clone, Debug)]
pub struct SeededRng {
    state: u64,
}

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }
}

impl Rng for SeededRng {
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}
