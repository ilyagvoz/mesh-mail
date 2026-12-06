//! Each fault, proved on real sockets through the relay: measured latency,
//! throughput under the cap, loss rates, reordering, duplication, and links
//! cut by partitions, flapping, offline nodes and stopped nodes.

mod common;

use std::time::Duration;

use common::*;
use mm_testkit::placeholder::{echo_node, udp_ping};
use mm_testkit::{
    BurstLoss, DropReason, FaultKind, LinkId, LinkProfile, Mesh, Proto, Schedule, Seed, TcpOnDown,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(10);

/// A mesh with a test-driven client `a` and echo nodes for the rest.
async fn mesh_with_echoes(seed: u64, echoes: &[&str]) -> (Mesh, mm_testkit::NodeCtx) {
    let mesh = Mesh::builder().seed(Seed(seed)).build();
    let a = mesh.add_external("a").unwrap();
    for name in echoes {
        mesh.add_task(name, echo_node).unwrap();
        a.wait_peer(name, Proto::Udp, WAIT).await.unwrap();
        a.wait_peer(name, Proto::Tcp, WAIT).await.unwrap();
    }
    (mesh, a)
}

async fn client_socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn latency_is_added_per_direction_on_udp_and_tcp() {
    let _t = TIMING.lock().await;
    let (mesh, a) = mesh_with_echoes(1, &["b"]).await;
    // Asymmetric: 80 ms out, 40 ms back.
    mesh.net()
        .set_profile("a", "b", LinkProfile::perfect().with_latency(ms(80)));
    mesh.net()
        .set_profile("b", "a", LinkProfile::perfect().with_latency(ms(40)));
    let sock = client_socket().await;
    let to = a.peer("b", Proto::Udp).unwrap();
    let mut rtts = Vec::new();
    for i in 0..5u8 {
        rtts.push(udp_ping(&sock, to, &[i; 32], ms(2000)).await.expect("echo"));
    }
    assert!(rtts.iter().all(|r| *r >= ms(120)), "never early: {rtts:?}");
    assert!(median(rtts.clone()) < ms(200), "close to 120 ms: {rtts:?}");

    let mut tcp = TcpStream::connect(a.peer("b", Proto::Tcp).unwrap())
        .await
        .unwrap();
    tcp.set_nodelay(true).unwrap();
    let mut rtts = Vec::new();
    let mut byte = [0u8; 1];
    for i in 0..3u8 {
        let start = Instant::now();
        tcp.write_all(&[i]).await.unwrap();
        tcp.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte[0], i);
        rtts.push(start.elapsed());
    }
    assert!(
        rtts.iter().all(|r| *r >= ms(120)),
        "tcp never early: {rtts:?}"
    );
    assert!(median(rtts.clone()) < ms(200), "tcp: {rtts:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jitter_spreads_delays_and_reorders_datagrams() {
    let _t = TIMING.lock().await;
    let mesh = Mesh::builder().seed(Seed(2)).build();
    let a = mesh.add_external("a").unwrap();
    let b = mesh.add_external("b").unwrap();
    let sink = b.bind_udp().unwrap();
    mesh.net().set_profile(
        "a",
        "b",
        LinkProfile::perfect()
            .with_latency(ms(60))
            .with_jitter(ms(40)),
    );
    let sock = client_socket().await;
    let start = Instant::now();
    let send = async {
        send_numbered(&sock, a.peer("b", Proto::Udp).unwrap(), 100, 64).await;
        start.elapsed()
    };
    let (sent_by, got) = tokio::join!(send, collect(&sink, ms(400)));
    assert_eq!(got.len(), 100, "no loss configured");
    let delays: Vec<Duration> = got.iter().map(|(_, t)| *t - start).collect();
    let first = *delays.iter().min().unwrap();
    let last = *delays.iter().max().unwrap();
    assert!(
        first >= ms(20),
        "jitter never goes below latency - jitter: {first:?}"
    );
    assert!(
        last <= ms(100) + sent_by + ms(80),
        "nor far above latency + jitter: {last:?}"
    );
    let inversions = got.windows(2).filter(|w| w[1].0 < w[0].0).count();
    assert!(inversions > 10, "jitter reorders datagrams: {inversions}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_throughput_stays_under_the_cap() {
    let _t = TIMING.lock().await;
    let mesh = Mesh::builder().seed(Seed(3)).build();
    let a = mesh.add_external("a").unwrap();
    let b = mesh.add_external("b").unwrap();
    let sink = b.bind_udp().unwrap();
    // 50 KB/s; 50 KB sent as fast as possible must take about a second.
    mesh.net().set_profile(
        "a",
        "b",
        LinkProfile::perfect()
            .with_bandwidth(50_000)
            .with_queue_limit(1 << 20),
    );
    let sock = client_socket().await;
    let start = Instant::now();
    let (_, got) = tokio::join!(
        send_numbered(&sock, a.peer("b", Proto::Udp).unwrap(), 50, 1000),
        collect(&sink, ms(500))
    );
    assert_eq!(got.len(), 50);
    let took = got.last().unwrap().1 - start;
    let rate = 50_000.0 / took.as_secs_f64();
    assert!(took >= ms(990), "the cap holds: {took:?}");
    assert!(rate > 50_000.0 * 0.6, "and is mostly used: {rate:.0} B/s");
    assert_eq!(mesh.net().stats("a", "b").dropped(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_bottleneck_queue_drops_the_tail() {
    let _t = TIMING.lock().await;
    let mesh = Mesh::builder().seed(Seed(4)).build();
    let a = mesh.add_external("a").unwrap();
    let b = mesh.add_external("b").unwrap();
    let sink = b.bind_udp().unwrap();
    mesh.net().set_profile(
        "a",
        "b",
        LinkProfile::perfect()
            .with_bandwidth(10_000)
            .with_queue_limit(5_000),
    );
    let sock = client_socket().await;
    let (_, got) = tokio::join!(
        send_numbered(&sock, a.peer("b", Proto::Udp).unwrap(), 30, 1000),
        collect(&sink, ms(1200))
    );
    let s = mesh.net().stats("a", "b");
    assert!(s.dropped_queue >= 15, "{s:?}");
    assert_eq!(got.len() as u64, s.packets_out);
    assert_eq!(s.packets_out + s.dropped_queue, 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_throughput_stays_under_the_cap() {
    let _t = TIMING.lock().await;
    let (mesh, a) = mesh_with_echoes(5, &["b"]).await;
    mesh.net()
        .set_profile("a", "b", LinkProfile::perfect().with_bandwidth(64_000));
    let mut tcp = TcpStream::connect(a.peer("b", Proto::Tcp).unwrap())
        .await
        .unwrap();
    let data: Vec<u8> = (0..64_000u32).map(|i| (i % 251) as u8).collect();
    let start = Instant::now();
    let (mut r, mut w) = tcp.split();
    let send = async {
        w.write_all(&data).await.unwrap();
    };
    let mut back = vec![0u8; data.len()];
    let recv = async {
        r.read_exact(&mut back).await.unwrap();
    };
    tokio::join!(send, recv);
    let took = start.elapsed();
    assert_eq!(back, data, "bytes intact and in order");
    assert!(took >= ms(950), "the cap holds: {took:?}");
    assert!(took < ms(2500), "and is mostly used: {took:?}");
}

/// Send 400 datagrams over a lossy link; the ordinals the relay dropped.
async fn lossy_run(seed: u64, profile: LinkProfile) -> (Vec<u64>, u64, usize) {
    let mesh = Mesh::builder().seed(Seed(seed)).build();
    let a = mesh.add_external("a").unwrap();
    let b = mesh.add_external("b").unwrap();
    let sink = b.bind_udp().unwrap();
    mesh.net().set_profile("a", "b", profile);
    let sock = client_socket().await;
    let (_, got) = tokio::join!(
        send_numbered(&sock, a.peer("b", Proto::Udp).unwrap(), 400, 100),
        collect(&sink, ms(300))
    );
    let link = LinkId::new("a", "b");
    let log = mesh.net().log();
    let mut dropped = log.dropped_ordinals(&link, DropReason::Loss);
    dropped.extend(log.dropped_ordinals(&link, DropReason::Burst));
    dropped.sort_unstable();
    let s = mesh.net().stats("a", "b");
    assert_eq!(s.packets_in, 400);
    assert_eq!(
        s.packets_out,
        got.len() as u64,
        "every pass reached the sink"
    );
    (dropped, s.dropped_loss + s.dropped_burst, got.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_loss_rate_is_within_bounds_and_replays_from_the_seed() {
    let profile = LinkProfile::perfect().with_loss(0.25);
    let (first, lost, got) = lossy_run(7, profile).await;
    // Binomial(400, 0.25): mean 100, sd 8.7.
    assert!((70..=130).contains(&lost), "{lost} lost");
    assert_eq!(lost as usize + got, 400);
    let (again, _, _) = lossy_run(7, profile).await;
    assert_eq!(first, again, "same seed, same packets lost");
    let (other, _, _) = lossy_run(8, profile).await;
    assert_ne!(first, other, "another seed, other packets");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn burst_loss_drops_runs_of_packets() {
    let profile = LinkProfile::perfect().with_burst_loss(BurstLoss::new(0.2, 6.0));
    let (dropped, lost, _) = lossy_run(9, profile).await;
    assert!((30..=140).contains(&lost), "{lost} lost");
    let runs = 1 + dropped.windows(2).filter(|w| w[1] != w[0] + 1).count();
    let mean_run = dropped.len() as f64 / runs as f64;
    assert!(mean_run >= 3.0, "losses come in runs: mean {mean_run:.1}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reorder_and_duplicate_show_at_the_receiver() {
    let mesh = Mesh::builder().seed(Seed(10)).build();
    let a = mesh.add_external("a").unwrap();
    let b = mesh.add_external("b").unwrap();
    let sink = b.bind_udp().unwrap();
    mesh.net().set_profile(
        "a",
        "b",
        LinkProfile::perfect()
            .with_latency(ms(5))
            .with_reorder(0.2, ms(30))
            .with_duplicate(0.1),
    );
    let sock = client_socket().await;
    let (_, got) = tokio::join!(
        send_numbered(&sock, a.peer("b", Proto::Udp).unwrap(), 200, 64),
        collect(&sink, ms(300))
    );
    let s = mesh.net().stats("a", "b");
    let c = counts(&got);
    assert_eq!(c.len(), 200, "every packet arrived");
    let dups = c.values().filter(|n| **n > 1).count() as u64;
    assert_eq!(dups, s.duplicated);
    assert!((8..=40).contains(&dups), "{dups} duplicated");
    assert!(
        (20..=65).contains(&s.reordered),
        "{} held back",
        s.reordered
    );
    // Overtaken: arrived after a later packet had.
    let mut highest = None;
    let mut late = 0u64;
    for (seq, _) in &got {
        if highest.is_some_and(|h| *seq < h) {
            late += 1;
        }
        highest = highest.max(Some(*seq));
    }
    assert!(
        late >= s.reordered / 2,
        "{late} overtaken, {} held back",
        s.reordered
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partition_stops_traffic_and_heal_restores_it() {
    let (mesh, a) = mesh_with_echoes(11, &["b", "c"]).await;
    let sock = client_socket().await;
    let to_b = a.peer("b", Proto::Udp).unwrap();
    let to_c = a.peer("c", Proto::Udp).unwrap();
    assert!(udp_ping(&sock, to_b, b"1", ms(1000)).await.is_some());
    assert!(udp_ping(&sock, to_c, b"2", ms(1000)).await.is_some());

    mesh.net().partition(&[&["a", "b"], &["c"]]);
    assert!(
        udp_ping(&sock, to_b, b"3", ms(1000)).await.is_some(),
        "same side"
    );
    assert!(
        udp_ping(&sock, to_c, b"4", ms(300)).await.is_none(),
        "cut off"
    );
    assert!(mesh.net().stats("a", "c").dropped_down >= 1);
    assert!(!mesh.net().is_up("b", "c"));

    mesh.net().heal();
    assert!(
        udp_ping(&sock, to_c, b"5", ms(1000)).await.is_some(),
        "healed"
    );
    let log = mesh.net().log().to_string();
    assert!(log.contains("a->c DOWN (partition)"), "{log}");
    assert!(log.contains("a->c UP (heal)"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stalls_across_a_partition_and_resumes_after_heal() {
    let (mesh, a) = mesh_with_echoes(12, &["c"]).await;
    let mut tcp = TcpStream::connect(a.peer("c", Proto::Tcp).unwrap())
        .await
        .unwrap();
    let mut buf = [0u8; 5];
    tcp.write_all(b"hello").await.unwrap();
    tcp.read_exact(&mut buf).await.unwrap();

    mesh.net().partition(&[&["a"], &["c"]]);
    tcp.write_all(b"stall").await.unwrap();
    let stalled = tokio::time::timeout(ms(300), tcp.read_exact(&mut buf)).await;
    assert!(stalled.is_err(), "nothing crosses the partition");
    mesh.net().heal();
    tokio::time::timeout(ms(2000), tcp.read_exact(&mut buf))
        .await
        .expect("resumes after heal")
        .unwrap();
    assert_eq!(&buf, b"stall", "nothing lost");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_reset_mode_closes_connections_when_the_link_drops() {
    let (mesh, a) = mesh_with_echoes(13, &["c"]).await;
    mesh.net()
        .update_profile("a", "c", |p| p.tcp_on_down = TcpOnDown::Reset);
    let mut tcp = TcpStream::connect(a.peer("c", Proto::Tcp).unwrap())
        .await
        .unwrap();
    let mut buf = [0u8; 2];
    tcp.write_all(b"hi").await.unwrap();
    tcp.read_exact(&mut buf).await.unwrap();
    mesh.net().cut("a", "c");
    let r = tokio::time::timeout(ms(2000), tcp.read(&mut buf))
        .await
        .expect("closed promptly");
    assert!(matches!(r, Ok(0) | Err(_)), "{r:?}");
    assert!(
        mesh.net()
            .log()
            .to_string()
            .contains("TCP connections reset")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_node_is_unreachable_until_back() {
    let (mesh, a) = mesh_with_echoes(14, &["b"]).await;
    let sock = client_socket().await;
    let to_b = a.peer("b", Proto::Udp).unwrap();
    mesh.set_offline("b", true);
    assert!(udp_ping(&sock, to_b, b"x", ms(300)).await.is_none());
    assert!(
        mesh.is_running("b"),
        "offline is a pulled cable, not a crash"
    );
    mesh.set_offline("b", false);
    assert!(udp_ping(&sock, to_b, b"y", ms(1000)).await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_node_drops_traffic_and_restart_keeps_its_address() {
    let (mesh, a) = mesh_with_echoes(15, &["b"]).await;
    let sock = client_socket().await;
    let to_b = a.peer("b", Proto::Udp).unwrap();
    assert!(udp_ping(&sock, to_b, b"1", ms(1000)).await.is_some());
    mesh.stop("b").await;
    assert!(udp_ping(&sock, to_b, b"2", ms(300)).await.is_none());
    assert!(mesh.net().stats("a", "b").dropped_no_listener >= 1);
    mesh.start("b").unwrap();
    mesh.wait_listening("b", Proto::Udp, WAIT).await.unwrap();
    assert_eq!(a.peer("b", Proto::Udp), Some(to_b));
    assert!(udp_ping(&sock, to_b, b"3", ms(1000)).await.is_some());
    let log = mesh.net().log().to_string();
    assert!(log.contains("node b stopped") && log.contains("node b started"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flapping_link_goes_down_and_up_on_schedule() {
    let (mesh, a) = mesh_with_echoes(16, &["b"]).await;
    mesh.net().schedule(
        "a",
        "b",
        Schedule::Flap {
            up: ms(150),
            down: ms(150),
            jitter: ms(30),
        },
    );
    let sock = client_socket().await;
    let to_b = a.peer("b", Proto::Udp).unwrap();
    let (mut ok, mut lost) = (0, 0);
    let start = Instant::now();
    let mut i = 0u32;
    while start.elapsed() < ms(1300) {
        i += 1;
        match udp_ping(&sock, to_b, &i.to_be_bytes(), ms(40)).await {
            Some(_) => ok += 1,
            None => lost += 1,
        }
    }
    mesh.net().stop_schedule("a", "b");
    assert!(ok > 3 && lost > 3, "{ok} answered, {lost} lost");
    let downs = mesh
        .net()
        .log()
        .events()
        .filter(|e| e.link == Some(LinkId::new("a", "b")))
        .filter(|e| matches!(e.kind, FaultKind::LinkDown { .. }))
        .count();
    assert!((3..=6).contains(&downs), "{downs} flaps");
    assert!(mesh.net().is_up("a", "b"), "up once the schedule stops");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeouts_carry_the_seed_and_the_faults() {
    let (mesh, _a) = mesh_with_echoes(17, &["b"]).await;
    mesh.net().cut("a", "b");
    mesh.net().note("waiting for the impossible");
    let err = mesh
        .wait_until(ms(50), "the impossible", || false)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("waiting for the impossible"), "{err}");
    assert!(err.contains("MM_TEST_SEED=17"), "{err}");
    assert!(err.contains("a->b DOWN (profile)"), "{err}");
    assert!(err.contains("note: waiting for the impossible"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_stream_stays_intact_through_rapid_flapping() {
    let (mesh, a) = mesh_with_echoes(18, &["b"]).await;
    // About a third of a second of transfer, across a dozen outages.
    mesh.net().set_profile_both(
        "a",
        "b",
        LinkProfile::perfect()
            .with_latency(ms(2))
            .with_bandwidth(1_000_000),
    );
    mesh.net().schedule(
        "a",
        "b",
        Schedule::Flap {
            up: ms(15),
            down: ms(10),
            jitter: ms(5),
        },
    );
    let mut tcp = TcpStream::connect(a.peer("b", Proto::Tcp).unwrap())
        .await
        .unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    let (mut r, mut w) = tcp.split();
    let mut back = vec![0u8; data.len()];
    let send = async { w.write_all(&data).await.unwrap() };
    let recv = async { r.read_exact(&mut back).await.unwrap() };
    tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(send, recv) })
        .await
        .expect("stream finishes");
    mesh.net().stop_schedule("a", "b");
    assert!(back == data, "no byte lost, duplicated or reordered");
    let s = mesh.net().stats("a", "b");
    assert_eq!(s.dropped(), 0, "streams never drop: {s:?}");
    let flaps = mesh
        .net()
        .log()
        .events()
        .filter(|e| e.link == Some(LinkId::new("a", "b")))
        .filter(|e| matches!(e.kind, FaultKind::LinkDown { .. }))
        .count();
    assert!(flaps >= 3, "the stream crossed outages: {flaps}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_capacity_stalls_tcp_until_capacity_returns() {
    let (mesh, a) = mesh_with_echoes(19, &["b"]).await;
    mesh.net()
        .set_profile("a", "b", LinkProfile::perfect().with_bandwidth(0));
    let mut tcp = TcpStream::connect(a.peer("b", Proto::Tcp).unwrap())
        .await
        .unwrap();
    tcp.write_all(b"wait").await.unwrap();
    let mut buf = [0u8; 4];
    let stalled = tokio::time::timeout(ms(300), tcp.read_exact(&mut buf)).await;
    assert!(stalled.is_err(), "nothing crosses a zero-capacity link");
    mesh.net()
        .update_profile("a", "b", |p| p.bandwidth_bytes_per_sec = Some(100_000));
    tokio::time::timeout(ms(2000), tcp.read_exact(&mut buf))
        .await
        .expect("flows once capacity returns")
        .unwrap();
    assert_eq!(&buf, b"wait");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_back_datagrams_do_not_delay_tcp_on_the_same_link() {
    let (mesh, a) = mesh_with_echoes(20, &["b"]).await;
    mesh.net().set_profile(
        "a",
        "b",
        LinkProfile::perfect().with_reorder(1.0, Duration::from_secs(5)),
    );
    let sock = client_socket().await;
    sock.send_to(b"slow", a.peer("b", Proto::Udp).unwrap())
        .await
        .unwrap();
    let mut tcp = TcpStream::connect(a.peer("b", Proto::Tcp).unwrap())
        .await
        .unwrap();
    tcp.write_all(b"fast").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(ms(1000), tcp.read_exact(&mut buf))
        .await
        .expect("TCP is not queued behind the held-back datagram")
        .unwrap();
}
