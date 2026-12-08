//! Mesh time over real QUIC sessions on slow, lossy and intermittent
//! links (design §13.2): a node whose clock is a day ahead finds its
//! offset from its neighbours' signed answers and steps to it, while the
//! nodes with good clocks keep theirs and flag it.

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TIMING, id, ms, now_ms, secs};
use mm_admission::sig::Signer as _;
use mm_net::{PeerId, SharedSecretTrust};
use mm_node::meshtime::SigningKey;
use mm_node::{
    Clock, MeshTime, Node, NodeConfig, NodeParams, PeerAddr, Spawner, TestCodec, TimeState,
};
use mm_testkit::{LinkProfile, Mesh, NodeCtx, Proto, Schedule, Seed};

const SECRET: [u8; 32] = [0x42; 32];
const MESH_ID: [u8; 32] = [0x01; 32];
const DAY: i64 = 86_400_000;
/// How close a node's mesh time must come to the true time: generous
/// beside a day, wide enough for 800 ms links with jitter.
const CLOSE_MS: i64 = 10_000;

#[derive(Debug)]
struct OffsetClock(i64);

impl Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        now_ms().saturating_add_signed(self.0)
    }
}

fn key(name: &str) -> SigningKey {
    let mut seed = [0u8; 32];
    seed[..name.len()].copy_from_slice(name.as_bytes());
    SigningKey::from_seed(&seed)
}

fn params() -> NodeParams {
    NodeParams {
        time_sample_interval: secs(2),
        time_sample_retry: ms(500),
        // Longer than any test here: a node that settles did so by a
        // decision (design v1.4 row 48).
        time_settle_wait: secs(600),
        ..NodeParams::for_tests()
    }
}

/// Nodes with clocks off by the given amounts, their mesh time kept here.
struct TimeMesh {
    mesh: Mesh,
    _dir: tempfile::TempDir,
    times: Arc<Mutex<HashMap<String, Arc<MeshTime>>>>,
}

impl TimeMesh {
    fn new(seed: u64, profile: LinkProfile) -> Self {
        Self {
            mesh: Mesh::builder()
                .seed(Seed::from_env_or(seed))
                .default_profile(profile)
                .build(),
            _dir: tempfile::tempdir().unwrap(),
            times: Arc::default(),
        }
    }

    /// Adds a node whose system clock is `offset_ms` off; `signer` is the
    /// key it signs its time answers with (its own, but for a forger).
    fn add(&self, name: &str, offset_ms: i64, signer: SigningKey, sampling: bool) {
        let dir = self._dir.path().join(name);
        let times = self.times.clone();
        let seed = signer.to_seed();
        self.mesh
            .add_task(name, move |ctx| {
                let signer = SigningKey::from_seed(&seed);
                run(ctx, dir.clone(), times.clone(), offset_ms, signer, sampling)
            })
            .unwrap();
    }

    fn time(&self, name: &str) -> Arc<MeshTime> {
        self.times.lock().unwrap().get(name).cloned().unwrap()
    }

    async fn wait(&self, timeout: Duration, what: &str, mut cond: impl FnMut() -> bool) {
        if let Err(e) = self.mesh.wait_until(timeout, what, &mut cond).await {
            let times = self.times.lock().unwrap();
            let mut report = String::new();
            for (n, t) in times.iter() {
                report += &format!("{n}: {:?}\n", t.report());
            }
            panic!("{e}\n{report}");
        }
    }

    /// How far `name`'s mesh time is from the true time.
    fn error_ms(&self, name: &str) -> i64 {
        self.time(name).now_ms() as i64 - now_ms() as i64
    }
}

async fn run(
    ctx: NodeCtx,
    dir: std::path::PathBuf,
    times: Arc<Mutex<HashMap<String, Arc<MeshTime>>>>,
    offset_ms: i64,
    signer: SigningKey,
    sampling: bool,
) {
    let name = ctx.name().to_owned();
    let me = id(&name);
    let time = Arc::new(MeshTime::new(Arc::new(OffsetClock(offset_ms))));
    time.set_signer(signer, MESH_ID);
    // Every node's real key, by id: a forged answer verifies under none.
    let keys: HashMap<PeerId, [u8; 32]> = ["N1", "N2", "N3", "N4", "N5"]
        .iter()
        .map(|n| (id(n), key(n).public_key().to_bytes()))
        .collect();
    time.set_keys(
        MESH_ID,
        Arc::new(move |p| keys.get(p).copied().into_iter().collect()),
    );
    times.lock().unwrap().insert(name.clone(), time.clone());
    let mut config = NodeConfig::new(name.clone(), me, dir);
    config.mesh_id = MESH_ID;
    config.params = NodeParams {
        time_sampling: sampling,
        ..params()
    };
    config.seed = ctx.seed();
    config.mesh_time = Some(time.clone());
    let spawn_ctx = ctx.clone();
    let spawner: Spawner = Arc::new(move |f| spawn_ctx.spawn(f));
    let handle = Node::start(
        config,
        ctx.bind_udp_std().unwrap(),
        Arc::new(SharedSecretTrust::new(me, MESH_ID, SECRET)),
        Arc::new(TestCodec),
        time,
        spawner,
    )
    .unwrap();
    let mut known = HashSet::new();
    loop {
        for (peer, addr) in ctx.peers(Proto::Udp) {
            if known.insert(peer.clone()) {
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

/// §19.3 step 7's clock fault: N3 a day ahead, N1 and N2 right.
async fn day_ahead(m: &TimeMesh, timeout: Duration) {
    m.add("N1", 0, key("N1"), true);
    m.add("N2", 0, key("N2"), true);
    m.add("N3", DAY, key("N3"), true);
    m.wait(
        timeout,
        "N3 to find its offset and step to mesh time",
        || m.times.lock().unwrap().len() == 3 && m.error_ms("N3").abs() < CLOSE_MS,
    )
    .await;
    let n3 = m.time("N3").report();
    let off = n3.offset_ms.unwrap();
    assert!((off + DAY).abs() < CLOSE_MS, "N3's offset {off}");
    assert!(
        matches!(n3.state, TimeState::Loose { .. }),
        "N3 should be loose: two unsynced sources agree, {n3:?}"
    );
    // Row 48: N3's step settled it. The good nodes settle once a sample
    // of N3 taken after its step agrees with their own (synced or loose
    // by rule (a)); a stay under rule (b) on each other alone does not
    // settle them. The wait (600 s here) is far off: a decision does it.
    assert!(m.time("N3").settled(), "N3 not settled by its step");
    m.wait(timeout, "N1 and N2 to settle by a decision", || {
        ["N1", "N2"].iter().all(|n| m.time(n).settled())
    })
    .await;
    // The good nodes are not moved. (Whether they saw N3 a day off
    // depends on whether they sampled it before it stepped; the last test
    // here shows the flagging with a node that cannot step.)
    for n in ["N1", "N2"] {
        let r = m.time(n).report();
        assert!(
            r.offset_ms.is_none_or(|o| o.abs() < CLOSE_MS),
            "{n} was moved: {r:?}"
        );
        assert!(m.error_ms(n).abs() < CLOSE_MS, "{n}'s time moved: {r:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_ahead_node_finds_mesh_time_on_a_slow_lossy_link() {
    let _t = TIMING.lock().await;
    // 800 ms each way, 100 ms jitter, 4 KiB/s, 5% loss.
    let m = TimeMesh::new(31, LinkProfile::degraded());
    day_ahead(&m, secs(120)).await;
    m.mesh.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_ahead_node_finds_mesh_time_on_a_congested_mobile_link() {
    let _t = TIMING.lock().await;
    // 150 ms each way, 80 ms jitter, 32 KiB/s, bursty loss, reordering.
    let m = TimeMesh::new(32, LinkProfile::mobile());
    day_ahead(&m, secs(90)).await;
    m.mesh.shutdown().await;
}

/// Links that keep going down: samples fail and are retried, N3 still
/// finds its time, and a node that was offline catches up when back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intermittent_links_and_an_offline_node() {
    let _t = TIMING.lock().await;
    let m = TimeMesh::new(33, LinkProfile::satellite());
    for (a, b) in [("N1", "N3"), ("N2", "N3"), ("N1", "N2")] {
        m.mesh
            .net()
            .schedule(a, b, Schedule::flap(secs(4), secs(3)));
    }
    m.mesh.net().set_offline("N2", true);
    m.add("N1", 0, key("N1"), true);
    m.add("N2", 0, key("N2"), true);
    m.add("N3", DAY, key("N3"), true);
    // With N2 away, N3 has one source: it must not move to it alone.
    tokio::time::sleep(secs(12)).await;
    let r = m.time("N3").report();
    assert_eq!(r.offset_ms, None, "moved on one source: {r:?}");
    assert!(m.error_ms("N3") > DAY - CLOSE_MS);
    m.mesh.net().set_offline("N2", false);
    m.wait(secs(120), "N3 to step once N2 is back", || {
        m.error_ms("N3").abs() < CLOSE_MS
    })
    .await;
    for n in ["N1", "N2"] {
        assert!(m.error_ms(n).abs() < CLOSE_MS, "{n} moved");
    }
    m.mesh.shutdown().await;
}

/// Two neighbours a day behind cannot pull a node whose answers they
/// cannot sign: forged answers are refused. A node a day ahead with
/// sampling switched off stays a day ahead, and the good nodes, which
/// agree with each other, flag its clock as off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_answers_are_refused_and_a_clock_that_stays_off_is_flagged() {
    let _t = TIMING.lock().await;
    let m = TimeMesh::new(34, LinkProfile::perfect());
    m.add("N1", -DAY, key("someone else"), true);
    m.add("N2", -DAY, key("someone else"), true);
    m.add("N3", 0, key("N3"), true);
    m.add("N4", DAY, key("N4"), false);
    m.add("N5", 0, key("N5"), true);
    m.wait(secs(30), "N3 and N5 to flag N4's clock", || {
        m.times.lock().unwrap().len() == 5
            && ["N3", "N5"].iter().all(|n| {
                let r = m.time(n).report();
                r.refused_samples >= 2 && r.disagreeing.contains(&id("N4"))
            })
    })
    .await;
    for n in ["N3", "N5"] {
        let r = m.time(n).report();
        assert!(m.error_ms(n).abs() < CLOSE_MS, "{n} moved: {r:?}");
        assert!(
            r.sources
                .iter()
                .all(|s| s.node == id("N4") || s.node == id("N3") || s.node == id("N5")),
            "a forged answer counted: {r:?}"
        );
        assert_eq!(r.disagreeing.len(), 1, "{r:?}");
    }
    // N4 answers, signed, but never samples: it stays a day ahead.
    assert_eq!(m.time("N4").report().samples, 0);
    assert!(m.error_ms("N4") > DAY - CLOSE_MS);
    m.mesh.shutdown().await;
}
