//! Helpers for the client's integration tests.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mm_client::testing::{FakeNode, ManualClock, SeededRng, TEST_CHUNK_SIZE, TestCrypto, unique};
use mm_client::{Client, ClientParts, Draft, KeyVault, MemoryVault, Params};

pub const T0: u64 = 1_800_000_000_000;

/// One device: its database path, vault and clock, so a test can drop the
/// client and open it again as after a restart.
pub struct Device {
    pub address: String,
    pub path: PathBuf,
    pub vault: Arc<MemoryVault>,
    pub clock: ManualClock,
    pub params: Params,
    /// The chunk size its files are cut into.
    pub chunk_size: usize,
    seed: u64,
}

impl Device {
    pub fn new(address: &str, clock: &ManualClock) -> Self {
        let dir = temp_root().join(format!("mm-client-it-{}-{}", std::process::id(), unique()));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            address: address.to_owned(),
            path: dir.join("mailbox.db"),
            vault: Arc::new(MemoryVault::default()),
            clock: clock.clone(),
            params: Params::default(),
            chunk_size: TEST_CHUNK_SIZE,
            seed: unique() + 1,
        }
    }

    pub fn open(&self, node: &FakeNode) -> Client {
        let parts = ClientParts {
            node: Box::new(node.link(&self.address)),
            crypto: Box::new(
                TestCrypto::new(
                    &self.address,
                    Box::new(self.clock.clone()),
                    Box::new(SeededRng::new(self.seed)),
                )
                .with_chunk_size(self.chunk_size),
            ),
            clock: Box::new(self.clock.clone()),
            rng: Box::new(SeededRng::new(self.seed ^ 0xabcdef)),
            params: self.params.clone(),
        };
        Client::open(
            &self.path,
            &self.address,
            self.vault.as_ref() as &dyn KeyVault,
            parts,
        )
        .unwrap()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

pub fn draft(to: &str, subject: &str, body: &str) -> Draft {
    Draft {
        to: to.to_owned(),
        subject: subject.to_owned(),
        body: body.to_owned(),
        ..Draft::default()
    }
}

/// Syncs until the client reports nothing more to do (bounded).
pub fn settle(client: &mut Client) {
    for _ in 0..20 {
        let report = client.sync_now().unwrap();
        assert!(report.error.is_none(), "sync failed: {:?}", report.error);
        if report.submitted == 0
            && report.pulled == 0
            && report.opened == 0
            && report.receipts_sent == 0
        {
            return;
        }
    }
    panic!("sync did not settle");
}

pub fn exists(path: &Path) -> bool {
    path.exists()
}

/// Where a test's databases go: `/dev/shm` (memory) where it exists, else
/// the system's temporary folder. The client's database syncs its writes
/// to disk, and on a CI disk those syncs took most of the time of the
/// tests that write many rows; no test here checks that a write survives
/// a power cut, so memory serves them alike.
pub fn temp_root() -> PathBuf {
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}
