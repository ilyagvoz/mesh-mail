//! One session per pair of nodes (design §7.4): simultaneous dials on a
//! slow link settle on one session at both ends, a steady 9.6 kbit/s link
//! keeps the session it first made with no rate given, start-ups on such a
//! link at about the same time link up with the test timers too, and a
//! restarted node, whichever end it is and whoever dialled the session it
//! left behind, replaces that dead session as fast as the tie-break allows.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use mm_net::SharedSecretTrust;
use mm_node::{
    Node, NodeConfig, NodeHandle, NodeParams, PeerAddr, Spawner, SystemClock, TestCodec,
};
use mm_testkit::{LinkProfile, Mesh, Proto, Seed};

type Reg = Arc<Mutex<HashMap<String, (NodeHandle, Arc<AtomicBool>)>>>;

/// A node that dials its neighbours only once its flag is set (the flag
/// outlives restarts).
fn add(mesh: &Mesh, dir: std::path::PathBuf, reg: Reg, name: &str, params: NodeParams) {
    let go = Arc::new(AtomicBool::new(false));
    // Each run gets its own seed, as a real restart does (NodeConfig::new
    // seeds from entropy): its endpoint then cannot send the old run's
    // peers a valid stateless reset, so their sessions die only by timeout.
    let runs = Arc::new(AtomicU64::new(0));
    let n = name.to_owned();
    mesh.add_task(name, move |ctx| {
        let (dir, reg, go, n, params) = (
            dir.join(&n),
            reg.clone(),
            go.clone(),
            n.clone(),
            params.clone(),
        );
        let run = runs.fetch_add(1, Ordering::SeqCst);
        async move {
            let me = id(&n);
            let socket = ctx.bind_udp_std().unwrap();
            let mut config = NodeConfig::new(n.clone(), me, dir);
            config.mesh_id = MESH_ID;
            config.params = params;
            config.seed = ctx.seed() ^ run.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let sc = ctx.clone();
            let spawner: Spawner = Arc::new(move |f| sc.spawn(f));
            let h = Node::start(
                config,
                socket,
                Arc::new(SharedSecretTrust::new(me, MESH_ID, SECRET)),
                Arc::new(TestCodec),
                Arc::new(SystemClock),
                spawner,
            )
            .unwrap();
            reg.lock()
                .unwrap()
                .insert(n.clone(), (h.clone(), go.clone()));
            let mut added = false;
            loop {
                if !added && go.load(Ordering::SeqCst) {
                    for (peer, addr) in ctx.peers(Proto::Udp) {
                        let _ = h.add_peer(PeerAddr {
                            id: id(&peer),
                            name: peer,
                            addr,
                            link_rate_kbps: None,
                        });
                        added = true;
                    }
                }
                tokio::time::sleep(ms(20)).await;
            }
        }
    })
    .unwrap();
}

fn get(reg: &Reg, n: &str) -> (NodeHandle, Arc<AtomicBool>) {
    reg.lock().unwrap().get(n).cloned().unwrap()
}

fn up(reg: &Reg, a: &str, b: &str) -> bool {
    get(reg, a).0.connected().is_ok_and(|c| c.contains(&id(b)))
}

async fn wait_both_up(reg: &Reg, timeout: Duration) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if up(reg, "a", "b") && up(reg, "b", "a") {
            return Some(start.elapsed());
        }
        tokio::time::sleep(ms(50)).await;
    }
    None
}

/// The tester's experiment (review of the node links change, F2), cut to
/// the band that failed: 3 s round trips, the second dial 0–4.5 s after
/// the first, both orders. Each run must reach one session at both ends
/// and keep it: no more than the one losing session closed per side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_dials_on_a_slow_link_settle_on_one_session() {
    let _t = TIMING.lock().await;
    let link = LinkProfile::perfect()
        .with_latency(ms(1500))
        .with_jitter(ms(20))
        .with_bandwidth(32 * 1024);
    let es: Vec<u64> = std::env::var("DUP_ES")
        .map(|v| v.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or(vec![0, 1500, 3000, 4500]);
    let mut bad = Vec::new();
    for e in es {
        for first in ["a", "b"] {
            let second = if first == "a" { "b" } else { "a" };
            let mesh = Mesh::builder()
                .seed(Seed::from_env_or(7 + e))
                .default_profile(link)
                .build();
            let dir = tempfile::tempdir().unwrap();
            let reg: Reg = Arc::default();
            for n in ["a", "b"] {
                add(
                    &mesh,
                    dir.path().to_path_buf(),
                    reg.clone(),
                    n,
                    NodeParams::for_tests(),
                );
            }
            while reg.lock().unwrap().len() < 2 {
                tokio::time::sleep(ms(20)).await;
            }
            get(&reg, first).1.store(true, Ordering::SeqCst);
            tokio::time::sleep(ms(e)).await;
            get(&reg, second).1.store(true, Ordering::SeqCst);
            let start = Instant::now();
            let up_after = wait_both_up(&reg, secs(40)).await;
            // Then it must stay up at both ends.
            let mut timeline = String::new();
            let mut dropped = false;
            for t in [3u64, 6, 12, 20, 25] {
                let target = start + secs(t);
                let now = Instant::now();
                if target > now {
                    tokio::time::sleep(target - now).await;
                }
                let (a, b) = (up(&reg, "a", "b"), up(&reg, "b", "a"));
                if up_after.is_some_and(|u| u < secs(t)) && !(a && b) {
                    dropped = true;
                }
                timeline += &format!(
                    " t{t}:{}{}",
                    if a { "A" } else { "-" },
                    if b { "B" } else { "-" }
                );
            }
            let sa = get(&reg, "a").0.stats().unwrap();
            let sb = get(&reg, "b").0.stats().unwrap();
            let line = format!(
                "first={first} e={e}ms both-up-after={up_after:?}{timeline} \
                 a(opened {}, closed {}) b(opened {}, closed {})",
                sa.sessions_opened, sa.sessions_closed, sb.sessions_opened, sb.sessions_closed
            );
            eprintln!("{line}");
            if up_after.is_none() || dropped || sa.sessions_closed > 1 || sb.sessions_closed > 1 {
                bad.push(line);
            }
            mesh.shutdown().await;
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Tester's review of #35: with the shipped timers and no link rate
/// given, a steady 9.6 kbit/s link (1 s each way) and a slow lossy one
/// ("P1": 9.6 kbit/s, 300 ms each way, 2% loss) lost the session they
/// first made, as fresh attempts crowded the link while both sign-ins
/// were on their way, and then crowded out every attempt after. Cut to
/// two runs that failed so: the second node dials 1.5 s (9.6 kbit/s) or
/// 0.75 s (P1) after the first. Each must reach one session at both ends
/// and keep it, as main does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_steady_slow_link_keeps_its_first_session_without_a_rate() {
    let _t = TIMING.lock().await;
    let k9 = LinkProfile::perfect()
        .with_latency(ms(1000))
        .with_jitter(ms(20))
        .with_bandwidth(1200);
    let p1 = LinkProfile::perfect()
        .with_latency(ms(300))
        .with_bandwidth(1200)
        .with_loss(0.02);
    let mut bad = Vec::new();
    for (name, link, e) in [("9.6 kbit/s", k9, 1500u64), ("P1", p1, 750)] {
        let mesh = Mesh::builder()
            .seed(Seed::from_env_or(7 + e))
            .default_profile(link)
            .build();
        let dir = tempfile::tempdir().unwrap();
        let reg: Reg = Arc::default();
        for n in ["a", "b"] {
            add(
                &mesh,
                dir.path().to_path_buf(),
                reg.clone(),
                n,
                NodeParams::default(),
            );
        }
        while reg.lock().unwrap().len() < 2 {
            tokio::time::sleep(ms(20)).await;
        }
        get(&reg, "a").1.store(true, Ordering::SeqCst);
        tokio::time::sleep(ms(e)).await;
        get(&reg, "b").1.store(true, Ordering::SeqCst);
        let start = Instant::now();
        let up_after = wait_both_up(&reg, secs(30)).await;
        // Then it must stay up at both ends, to 45 s from the start.
        let mut dropped = None;
        while up_after.is_some() && start.elapsed() < secs(45) {
            if !(up(&reg, "a", "b") && up(&reg, "b", "a")) {
                dropped = Some(start.elapsed());
                break;
            }
            tokio::time::sleep(ms(100)).await;
        }
        let sa = get(&reg, "a").0.stats().unwrap();
        let sb = get(&reg, "b").0.stats().unwrap();
        let held = |s: &mm_node::NodeStats| s.sessions_opened - s.sessions_closed;
        let line = format!(
            "{name}: both ends up {up_after:?}, dropped {dropped:?}, sessions held a {} b {}",
            held(&sa),
            held(&sb)
        );
        eprintln!("{line}");
        if up_after.is_none() || dropped.is_some() || held(&sa) != 1 || held(&sb) != 1 {
            bad.push(line);
        }
        mesh.shutdown().await;
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The tester's start-up probe on 9.6 kbit/s with 1 s each way and no
/// rate given: with the test timers, two nodes that dialled each other
/// within 3 s never both had a session in 45 s. Each dial's handshake
/// gave up after the 5 s idle timeout, just before the peer's first
/// answer (each end's own Initial and resends went out ahead of its
/// answer to the other); with a first dial waiting as the server side
/// would, the dialler then gave its sign-in up while the peer's answer,
/// sent within the peer's limit, was on its way. Now each run must have
/// one session at both ends within 30 s and keep it for 20 s more: both
/// orders at once, a second dial 1.5 s and 3 s later, and once with the
/// shipped timers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_link_start_ups_at_once_settle_on_one_session_with_test_timers() {
    let _t = TIMING.lock().await;
    let k9 = LinkProfile::perfect()
        .with_latency(ms(1000))
        .with_jitter(ms(20))
        .with_bandwidth(1200);
    let mut bad = Vec::new();
    for (timers, first, e) in [
        ("test", "a", 0u64),
        ("test", "b", 0),
        ("test", "a", 1500),
        ("test", "b", 3000),
        ("shipped", "a", 0),
    ] {
        let params = if timers == "test" {
            NodeParams::for_tests()
        } else {
            NodeParams::default()
        };
        let second = if first == "a" { "b" } else { "a" };
        let mesh = Mesh::builder()
            .seed(Seed::from_env_or(7 + e))
            .default_profile(k9)
            .build();
        let dir = tempfile::tempdir().unwrap();
        let reg: Reg = Arc::default();
        for n in ["a", "b"] {
            add(
                &mesh,
                dir.path().to_path_buf(),
                reg.clone(),
                n,
                params.clone(),
            );
        }
        while reg.lock().unwrap().len() < 2 {
            tokio::time::sleep(ms(20)).await;
        }
        get(&reg, first).1.store(true, Ordering::SeqCst);
        tokio::time::sleep(ms(e)).await;
        get(&reg, second).1.store(true, Ordering::SeqCst);
        let start = Instant::now();
        let up_after = wait_both_up(&reg, secs(30)).await;
        let mut dropped = None;
        if let Some(u) = up_after {
            while start.elapsed() < u + secs(20) {
                if !(up(&reg, "a", "b") && up(&reg, "b", "a")) {
                    dropped = Some(start.elapsed());
                    break;
                }
                tokio::time::sleep(ms(100)).await;
            }
        }
        let sa = get(&reg, "a").0.stats().unwrap();
        let sb = get(&reg, "b").0.stats().unwrap();
        let held = |s: &mm_node::NodeStats| s.sessions_opened - s.sessions_closed;
        let line = format!(
            "{timers} timers, {first} first, e={e}ms: both ends up {up_after:?}, \
             dropped {dropped:?}, sessions held a {} b {}",
            held(&sa),
            held(&sb)
        );
        eprintln!("{line}");
        if up_after.is_none() || dropped.is_some() || held(&sa) != 1 || held(&sb) != 1 {
            bad.push(line);
        }
        mesh.shutdown().await;
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The higher-id node restarts while the lower-id node's session to it,
/// dialled by the lower id, is dead but not timed out. Its new dial loses
/// the tie-break, but the held session fails its probe, so the new one
/// replaces it long before the idle timeout would have closed the old.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_peer_dialling_in_the_losing_direction_gets_through() {
    let _t = TIMING.lock().await;
    let (lo, hi) = if id("a") < id("b") {
        ("a", "b")
    } else {
        ("b", "a")
    };
    let mut p = NodeParams::for_tests();
    // Dead sessions would linger for two minutes without the probe.
    p.link.idle_timeout = Some(secs(120));
    p.server_idle_timeout = secs(120);
    let mesh = Mesh::builder()
        .seed(Seed::from_env_or(31))
        .default_profile(LinkProfile::satellite())
        .build();
    let dir = tempfile::tempdir().unwrap();
    let reg: Reg = Arc::default();
    for n in ["a", "b"] {
        add(&mesh, dir.path().to_path_buf(), reg.clone(), n, p.clone());
    }
    while reg.lock().unwrap().len() < 2 {
        tokio::time::sleep(ms(20)).await;
    }
    // Only the lower id dials: the session is dialled by it.
    get(&reg, lo).1.store(true, Ordering::SeqCst);
    assert!(wait_both_up(&reg, secs(30)).await.is_some());
    get(&reg, hi).1.store(true, Ordering::SeqCst);

    let opened_before = get(&reg, lo).0.stats().unwrap().sessions_opened;
    // A crash, not a clean stop: the old run's close never reaches lo.
    mesh.set_offline(hi, true);
    reg.lock().unwrap().remove(hi);
    mesh.restart(hi).await.unwrap();
    while !reg.lock().unwrap().contains_key(hi) {
        tokio::time::sleep(ms(20)).await;
    }
    tokio::time::sleep(secs(1)).await;
    mesh.set_offline(hi, false);
    let start = Instant::now();
    // The restarted node dials at once (its flag is set); the probe of the
    // dead session takes at most dup_window plus four round trips.
    let mut ok = false;
    while start.elapsed() < secs(60) {
        let fresh = get(&reg, hi).0;
        if fresh.is_running()
            && fresh.connected().is_ok_and(|c| c.contains(&id(lo)))
            && up(&reg, lo, hi)
            && get(&reg, lo).0.stats().unwrap().sessions_opened > opened_before
        {
            ok = true;
            break;
        }
        tokio::time::sleep(ms(100)).await;
    }
    let took = start.elapsed();
    let s_lo = get(&reg, lo).0.stats().unwrap();
    assert!(ok, "no session after {took:?}; {lo}: {s_lo:?}");
    assert!(took < secs(60), "took {took:?}");
    eprintln!("reconnected {took:?} after the restart; {lo}: {s_lo:?}");
    // And it stays: the old one is not resurrected, the new one not refused.
    tokio::time::sleep(secs(5)).await;
    assert!(up(&reg, lo, hi) && up(&reg, hi, lo));
    mesh.shutdown().await;
}

/// Simultaneous dials where the two ends would judge the probe of the
/// lower-id end's session differently. The higher end's probe is answered
/// in one round trip (3 s); the lower end's waits for an answer held back
/// 3 s and gives up after 4.5 s, i.e. after the higher end has already
/// decided but before that decision reaches it. On a slow, lossy link one
/// lost exchange does the same. Each end judging alone, the lower end kept
/// the higher dialler's session and the higher end the lower dialler's:
/// each closed the one the other kept, and the link dropped. Only the lower
/// end decides now, so every run settles on one session at both ends and
/// never drops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_that_fails_at_one_end_still_leaves_one_session() {
    let _t = TIMING.lock().await;
    let (lo, hi) = if id("a") < id("b") {
        ("a", "b")
    } else {
        ("b", "a")
    };
    let link = LinkProfile::perfect()
        .with_latency(ms(1500))
        .with_jitter(ms(20))
        .with_bandwidth(32 * 1024);
    // The higher id dials after the lower one's session is half set up,
    // so that session is held at both ends when the higher id's arrives.
    let es: Vec<u64> = std::env::var("DUP_ES")
        .map(|v| v.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or(vec![2000, 2500]);
    let mut bad = Vec::new();
    for e in es {
        let mesh = Mesh::builder()
            .seed(Seed::from_env_or(91 + e))
            .default_profile(link)
            .build();
        let dir = tempfile::tempdir().unwrap();
        let reg: Reg = Arc::default();
        let mut p_lo = NodeParams::for_tests();
        p_lo.probe_timeout = Some(ms(4500));
        let mut p_hi = NodeParams::for_tests();
        p_hi.status_answer_delay = ms(3000);
        add(&mesh, dir.path().to_path_buf(), reg.clone(), lo, p_lo);
        add(&mesh, dir.path().to_path_buf(), reg.clone(), hi, p_hi);
        while reg.lock().unwrap().len() < 2 {
            tokio::time::sleep(ms(20)).await;
        }
        get(&reg, lo).1.store(true, Ordering::SeqCst);
        tokio::time::sleep(ms(e)).await;
        get(&reg, hi).1.store(true, Ordering::SeqCst);
        let start = Instant::now();
        let mut up_at = None;
        let mut dropped = false;
        let mut timeline = String::new();
        let mut last = String::new();
        while start.elapsed() < secs(30) {
            let (a, b) = (up(&reg, lo, hi), up(&reg, hi, lo));
            if a && b && up_at.is_none() {
                up_at = Some(start.elapsed());
            }
            // Down at either end once up: one end alone counts too.
            if up_at.is_some() && !(a && b) {
                dropped = true;
            }
            let st = format!("{}{}", if a { "L" } else { "-" }, if b { "H" } else { "-" });
            if st != last {
                timeline += &format!(" {:.1}s:{st}", start.elapsed().as_secs_f32());
                last = st;
            }
            tokio::time::sleep(ms(250)).await;
        }
        let sl = get(&reg, lo).0.stats().unwrap();
        let sh = get(&reg, hi).0.stats().unwrap();
        let line = format!(
            "e={e}ms up_at={up_at:?} dropped={dropped} lo(opened {}, closed {}) \
             hi(opened {}, closed {}) timeline:{timeline}",
            sl.sessions_opened, sl.sessions_closed, sh.sessions_opened, sh.sessions_closed
        );
        eprintln!("{line}");
        let held = |s: &mm_node::NodeStats| s.sessions_opened - s.sessions_closed;
        if up_at.is_none()
            || dropped
            || held(&sl) != 1
            || held(&sh) != 1
            || !(up(&reg, lo, hi) && up(&reg, hi, lo))
        {
            bad.push(line);
        }
        mesh.shutdown().await;
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Crashes `restarting` while the only session, dialled by `dialler`, is
/// up; it comes back after a second and dials at once. Returns when the
/// restarted end first reported the link up and when both ends did (the
/// other end with a new session), counted from the moment it is back, and
/// whether both ends still hold it 5 s later.
async fn restart_once(
    restarting: &str,
    dialler: &str,
    seed: u64,
) -> (Option<Duration>, Option<Duration>, bool) {
    let other = if restarting == "a" { "b" } else { "a" };
    let mut p = NodeParams::for_tests();
    // The dead session lingers for two minutes unless it is replaced.
    p.link.idle_timeout = Some(secs(120));
    p.server_idle_timeout = secs(120);
    let mesh = Mesh::builder().seed(Seed::from_env_or(seed)).build();
    let dir = tempfile::tempdir().unwrap();
    let reg: Reg = Arc::default();
    for n in ["a", "b"] {
        add(&mesh, dir.path().to_path_buf(), reg.clone(), n, p.clone());
    }
    while reg.lock().unwrap().len() < 2 {
        tokio::time::sleep(ms(20)).await;
    }
    get(&reg, dialler).1.store(true, Ordering::SeqCst);
    assert!(wait_both_up(&reg, secs(30)).await.is_some());
    // Both may dial from now on; a live session keeps either from it.
    get(&reg, restarting).1.store(true, Ordering::SeqCst);
    let opened_before = get(&reg, other).0.stats().unwrap().sessions_opened;
    // A crash: the old run's close never reaches the other end.
    mesh.set_offline(restarting, true);
    reg.lock().unwrap().remove(restarting);
    mesh.restart(restarting).await.unwrap();
    while !reg.lock().unwrap().contains_key(restarting) {
        tokio::time::sleep(ms(20)).await;
    }
    tokio::time::sleep(secs(1)).await;
    mesh.set_offline(restarting, false);
    let start = Instant::now();
    let (mut first_up, mut both_up) = (None, None);
    while start.elapsed() < secs(60) && both_up.is_none() {
        let mine = up(&reg, restarting, other);
        if mine && first_up.is_none() {
            first_up = Some(start.elapsed());
        }
        if mine
            && up(&reg, other, restarting)
            && get(&reg, other).0.stats().unwrap().sessions_opened > opened_before
        {
            both_up = Some(start.elapsed());
        }
        tokio::time::sleep(ms(50)).await;
    }
    tokio::time::sleep(secs(5)).await;
    let kept = up(&reg, restarting, other) && up(&reg, other, restarting);
    mesh.shutdown().await;
    (first_up, both_up, kept)
}

/// A restart of either end, with the session it left behind dialled by
/// either end, is replaced as fast as the tie-break allows, and the two
/// ends agree soon after the restarted one takes the link for up.
///
/// Where the new dial wins the tie-break (it is the lower id's, or the same
/// node dialled the held one) the other end takes it at once. Where it
/// loses (the higher id restarted and the lower id's session is held) the
/// lower end first probes its held session, which takes up to its probe
/// timeout (3 s plus four round trips in tests). Before only the lower end
/// probed, the higher end also held back a lower-id restart's dial behind
/// a session it had dialled itself, for two probe timeouts (6.6 s on this
/// link), the restarted end taking the link for up all along.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_of_either_end_is_replaced_without_waiting() {
    let _t = TIMING.lock().await;
    let (lo, hi) = if id("a") < id("b") {
        ("a", "b")
    } else {
        ("b", "a")
    };
    let mut bad = Vec::new();
    for (restarting, dialler, bound) in [
        (lo, hi, secs(3)),
        (lo, lo, secs(3)),
        (hi, hi, secs(3)),
        (hi, lo, secs(8)),
    ] {
        let who = |n: &str| if n == lo { "lower" } else { "higher" };
        let (first_up, both_up, kept) = restart_once(restarting, dialler, 41).await;
        let line = format!(
            "{} id restarts, session dialled by the {} id: restarted end up after \
             {first_up:?}, both after {both_up:?}, kept 5 s later: {kept}",
            who(restarting),
            who(dialler)
        );
        eprintln!("{line}");
        if !both_up.is_some_and(|t| t < bound) || !kept {
            bad.push(line);
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A link that goes down long enough to kill the session strands the
/// redials begun while it is down: their first packets are lost, and QUIC
/// sends them again only after its probe timeout, three round trips (9 s
/// on this link), then doubling. Fresh attempts, from half a handshake on
/// while the peer answers nothing, bring the link back within about one
/// and a half handshakes and a sign-in once it returns. The link comes
/// back a second after the first redial's packets were lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redials_stranded_by_an_outage_come_through_once_the_link_returns() {
    let _t = TIMING.lock().await;
    let link = LinkProfile::perfect()
        .with_latency(ms(1500))
        .with_jitter(ms(20))
        .with_bandwidth(32 * 1024);
    let mut bad = Vec::new();
    for seed in [61u64, 62] {
        let mesh = Mesh::builder()
            .seed(Seed::from_env_or(seed))
            .default_profile(link)
            .build();
        let dir = tempfile::tempdir().unwrap();
        let reg: Reg = Arc::default();
        for n in ["a", "b"] {
            add(
                &mesh,
                dir.path().to_path_buf(),
                reg.clone(),
                n,
                NodeParams::for_tests(),
            );
        }
        while reg.lock().unwrap().len() < 2 {
            tokio::time::sleep(ms(20)).await;
        }
        for n in ["a", "b"] {
            get(&reg, n).1.store(true, Ordering::SeqCst);
        }
        assert!(
            wait_both_up(&reg, secs(30)).await.is_some(),
            "first contact"
        );
        tokio::time::sleep(secs(3)).await;
        mesh.net().cut("a", "b");
        let start = Instant::now();
        while up(&reg, "a", "b") || up(&reg, "b", "a") {
            assert!(start.elapsed() < secs(40), "the dead session never closed");
            tokio::time::sleep(ms(50)).await;
        }
        // The first packet lost after that is a redial's.
        let lost =
            || mesh.net().stats("a", "b").dropped_down + mesh.net().stats("b", "a").dropped_down;
        let before = lost();
        let start = Instant::now();
        while lost() == before {
            assert!(
                start.elapsed() < secs(10),
                "no redial while the link was down"
            );
            tokio::time::sleep(ms(20)).await;
        }
        tokio::time::sleep(secs(1)).await;
        mesh.net().restore("a", "b");
        let back = wait_both_up(&reg, secs(30)).await;
        tokio::time::sleep(secs(5)).await;
        let kept = up(&reg, "a", "b") && up(&reg, "b", "a");
        let sa = get(&reg, "a").0.stats().unwrap();
        let sb = get(&reg, "b").0.stats().unwrap();
        let held = |s: &mm_node::NodeStats| s.sessions_opened - s.sessions_closed;
        let line = format!(
            "seed {seed}: both ends up {back:?} after the link returned, kept 5 s later: {kept}, \
             sessions held a {} b {}",
            held(&sa),
            held(&sb)
        );
        eprintln!("{line}");
        if !back.is_some_and(|t| t < secs(10)) || !kept || held(&sa) != 1 || held(&sb) != 1 {
            bad.push(line);
        }
        mesh.shutdown().await;
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
