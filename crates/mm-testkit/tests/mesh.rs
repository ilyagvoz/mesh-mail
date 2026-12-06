//! The shape of the mission's final check, with placeholder nodes: three
//! servers with two clients each, over low-bandwidth, high-latency,
//! intermittent links, while a server drops offline and another restarts.
//! Every client keeps retrying until every server has answered every one of
//! its messages, as store-and-forward mail will.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use mm_testkit::placeholder::{echo_node, udp_ping};
use mm_testkit::{LinkProfile, Mesh, Proto, Schedule, Seed};
use tokio::net::UdpSocket;

const SERVERS: [&str; 3] = ["s1", "s2", "s3"];
const MESSAGES: u32 = 5;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_servers_six_clients_over_bad_links_all_get_through() {
    let mesh = Mesh::builder()
        .seed(Seed::from_env_or(41))
        .default_profile(LinkProfile::satellite())
        .build();
    for s in SERVERS {
        mesh.add_task(s, echo_node).unwrap();
    }
    let mut clients = Vec::new();
    for s in SERVERS {
        for c in 1..=2 {
            let name = format!("{s}-c{c}");
            let ctx = mesh.add_external(&name).unwrap();
            // A client's own server is over a congested mobile link.
            mesh.net()
                .set_profile_both(&name, s, LinkProfile::mobile().with_loss(0.05));
            clients.push(ctx);
        }
    }
    for c in &clients {
        for s in SERVERS {
            c.wait_peer(s, Proto::Udp, Duration::from_secs(10))
                .await
                .unwrap();
        }
    }

    // Intermittent: s1's clients lose their link every so often.
    for c in ["s1-c1", "s1-c2"] {
        mesh.net().schedule(
            c,
            "s1",
            Schedule::Flap {
                up: ms(1500),
                down: ms(400),
                jitter: ms(200),
            },
        );
    }

    let answered = Arc::new(AtomicUsize::new(0));
    let mut work = tokio::task::JoinSet::new();
    for c in &clients {
        for s in SERVERS {
            let to = c.peer(s, Proto::Udp).unwrap();
            let tag = format!("{}>{s}", c.name());
            let answered = answered.clone();
            work.spawn(async move {
                let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                for m in 0..MESSAGES {
                    let payload = format!("{tag}#{m}");
                    // Retry until answered, as an outbox would.
                    while udp_ping(&sock, to, payload.as_bytes(), ms(800))
                        .await
                        .is_none()
                    {}
                    answered.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    }

    // Meanwhile: s3 drops off the network, and s2 crashes and restarts.
    tokio::time::sleep(ms(300)).await;
    mesh.set_offline("s3", true);
    mesh.stop("s2").await;
    tokio::time::sleep(ms(800)).await;
    mesh.start("s2").unwrap();
    tokio::time::sleep(ms(400)).await;
    mesh.set_offline("s3", false);

    let total = clients.len() * SERVERS.len() * MESSAGES as usize;
    let done = mesh
        .wait_until(Duration::from_secs(60), "every message answered", || {
            answered.load(Ordering::Relaxed) == total
        })
        .await;
    if let Err(e) = done {
        panic!("{e}");
    }
    while work.join_next().await.is_some() {}

    let report = mesh.report();
    let stats = mesh.net().all_stats();
    let sum = |f: fn(&mm_testkit::LinkStats) -> u64| stats.iter().map(|(_, s)| f(s)).sum::<u64>();
    assert!(sum(|s| s.dropped_down) > 0, "outages happened\n{report}");
    assert!(
        sum(|s| s.dropped_no_listener) > 0,
        "s2's restart was felt\n{report}"
    );
    assert!(
        sum(|s| s.dropped_loss + s.dropped_burst) > 0,
        "loss happened\n{report}"
    );
}
