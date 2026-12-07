//! Runs real nodes inside the mm-testkit fault harness.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mm_net::{PeerId, SharedSecretTrust};
use mm_node::{
    ItemId, MailboxId, Node, NodeConfig, NodeHandle, NodeParams, PeerAddr, Spawner, SystemClock,
    TestCodec, TestItem,
};
use mm_testkit::{LinkProfile, Mesh, NodeCtx, Proto, Seed};

/// The test mesh's shared secret (test-only trust).
pub const SECRET: [u8; 32] = [0x42; 32];
pub const MESH_ID: [u8; 32] = [0x01; 32];

/// The tests in one binary take turns, so slow CI machines don't run
/// several simulated meshes at once.
pub static TIMING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

pub fn id(name: &str) -> PeerId {
    PeerId::for_test_name(name)
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A mailbox id per (node, user).
pub fn mailbox(node: &str, user: u8) -> MailboxId {
    let mut m = [user; 16];
    let n = node.as_bytes();
    m[..n.len().min(8)].copy_from_slice(&n[..n.len().min(8)]);
    m
}

/// Mail from `from` to `user` on `to`, a day to live.
pub fn mail(from: &str, to: &str, user: u8, n: u32, size: usize) -> Vec<u8> {
    let mut payload = format!("{from}->{to}#{n}:").into_bytes();
    payload.resize(size.max(payload.len()), b'.');
    TestItem::mail(
        id(from),
        id(to),
        mailbox(to, user),
        now_ms() + 86_400_000,
        payload,
    )
    .encode()
}

pub fn item_id(bytes: &[u8]) -> ItemId {
    use mm_node::ItemCodec;
    TestCodec.id(bytes)
}

type Registry = Arc<Mutex<HashMap<String, NodeHandle>>>;

/// A harness mesh of real nodes with their stores on disk.
pub struct TestMesh {
    pub mesh: Mesh,
    dir: tempfile::TempDir,
    reg: Registry,
}

impl TestMesh {
    pub fn new(seed: u64, profile: LinkProfile) -> Self {
        let mesh = Mesh::builder()
            .seed(Seed::from_env_or(seed))
            .default_profile(profile)
            .build();
        Self {
            mesh,
            dir: tempdir(),
            reg: Arc::default(),
        }
    }

    pub fn data_dir(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Adds and starts a node. `routes`: per destination, the neighbours
    /// to go through.
    pub fn add_node(&self, name: &str, params: NodeParams, routes: &[(&str, &[&str])]) {
        let dir = self.data_dir(name);
        let reg = self.reg.clone();
        let routes: Vec<(PeerId, Vec<PeerId>)> = routes
            .iter()
            .map(|(d, via)| (id(d), via.iter().map(|v| id(v)).collect()))
            .collect();
        self.mesh
            .add_task(name, move |ctx| {
                run_node(
                    ctx,
                    dir.clone(),
                    reg.clone(),
                    params.clone(),
                    routes.clone(),
                )
            })
            .unwrap();
    }

    /// The handle of the node's current run.
    pub fn node(&self, name: &str) -> NodeHandle {
        self.reg
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .expect("node started")
    }

    /// Waits until `name`'s current run is up.
    pub async fn wait_started(&self, name: &str) -> NodeHandle {
        let reg = self.reg.clone();
        let n = name.to_owned();
        self.mesh
            .wait_for(secs(10), &format!("{name} to start"), || {
                let h = reg.lock().unwrap().get(&n).cloned();
                std::future::ready(h.filter(NodeHandle::is_running))
            })
            .await
            .unwrap()
    }

    pub async fn restart(&self, name: &str) -> NodeHandle {
        self.reg.lock().unwrap().remove(name);
        self.mesh.restart(name).await.unwrap();
        self.wait_started(name).await
    }

    /// Waits until `a` has a session with `b`.
    pub async fn wait_connected(&self, a: &str, b: &str, timeout: Duration) {
        let reg = self.reg.clone();
        let (a2, b_id) = (a.to_owned(), id(b));
        self.mesh
            .wait_until(timeout, &format!("{a} to connect to {b}"), || {
                reg.lock()
                    .unwrap()
                    .get(&a2)
                    .and_then(|h| h.connected().ok())
                    .is_some_and(|c| c.contains(&b_id))
            })
            .await
            .unwrap();
    }

    /// Waits until `cond` holds, polling; panics with the fault report.
    pub async fn wait(&self, timeout: Duration, what: &str, mut cond: impl FnMut() -> bool) {
        if let Err(e) = self.mesh.wait_until(timeout, what, &mut cond).await {
            let mut stats = String::new();
            for (name, h) in self.reg.lock().unwrap().iter() {
                stats += &format!(
                    "{name}: queue {:?} stats {:?}\n",
                    h.queue_size().ok(),
                    h.stats().ok()
                );
            }
            panic!("{e}\n{stats}");
        }
    }
}

async fn run_node(
    ctx: NodeCtx,
    dir: PathBuf,
    reg: Registry,
    params: NodeParams,
    routes: Vec<(PeerId, Vec<PeerId>)>,
) {
    let name = ctx.name().to_owned();
    let me = id(&name);
    let socket = ctx.bind_udp_std().unwrap();
    let mut config = NodeConfig::new(name.clone(), me, dir);
    config.mesh_id = MESH_ID;
    config.params = params;
    config.seed = ctx.seed();
    config.routes = routes;
    let spawn_ctx = ctx.clone();
    let spawner: Spawner = Arc::new(move |f| spawn_ctx.spawn(f));
    let handle = Node::start(
        config,
        socket,
        Arc::new(SharedSecretTrust::new(me, MESH_ID, SECRET)),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        spawner,
    )
    .unwrap();
    reg.lock().unwrap().insert(name.clone(), handle.clone());
    // Neighbours appear as the harness gives them relay addresses.
    let mut known = HashSet::new();
    loop {
        for (peer, addr) in ctx.peers(Proto::Udp) {
            if !peer.starts_with("rogue") && known.insert(peer.clone()) {
                let _ = handle.add_peer(PeerAddr {
                    id: id(&peer),
                    name: peer,
                    addr,
                    link_rate_kbps: None,
                });
            }
        }
        tokio::time::sleep(ms(100)).await;
    }
}

/// A temporary folder for a test's stores: in `/dev/shm` (memory) where
/// it exists, else the system's. The stores sync every write to disk
/// (`synchronous = FULL`), and on a CI disk those syncs took most of the
/// time of the tests that write thousands of rows; no test here checks
/// that a write survives a power cut, so memory serves them alike.
pub fn tempdir() -> tempfile::TempDir {
    let shm = std::path::Path::new("/dev/shm");
    if shm.is_dir()
        && let Ok(dir) = tempfile::tempdir_in(shm)
    {
        return dir;
    }
    tempfile::tempdir().unwrap()
}
