//! A node estimates each peer link's rate by itself (design §14.6, row
//! 44): with no `link_rate_kbps` configured, it times the peer's answers,
//! probing a link with no other traffic, keeps the estimate across a
//! restart, and the dial rules use it.

mod common;

use std::time::Duration;

use common::*;
use mm_node::NodeParams;
use mm_testkit::LinkProfile;

/// Test timers, with probes a second apart so a link with no traffic gets
/// its two samples quickly.
fn params() -> NodeParams {
    NodeParams {
        probe_retry: Duration::from_secs(1),
        probe_answer_gap: Duration::from_secs(1),
        ..NodeParams::for_tests()
    }
}

/// 64 kbit/s (8000 bytes a second) each way, 100 ms each way: slow enough
/// that one datagram's airtime (150 ms) dwarfs the timer's looks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_estimates_a_slow_links_rate_by_itself_and_keeps_it() {
    let _t = TIMING.lock().await;
    let link = LinkProfile::perfect()
        .with_latency(ms(100))
        .with_bandwidth(8000);
    let m = TestMesh::new(441, link);
    m.add_node("a", params(), &[]);
    m.add_node("b", params(), &[]);
    let a = m.wait_started("a").await;
    m.wait_started("b").await;
    let b_id = id("b");
    m.wait(secs(20), "a's estimate of the link from b", || {
        a.link_rate(&b_id).ok().flatten().is_some()
    })
    .await;
    let r = a.link_rate(&b_id).unwrap().unwrap();
    eprintln!("estimated {r:.1} kbit/s on a 64 kbit/s link");
    assert!(
        (64.0 * 0.6..=64.0 * 1.25).contains(&r),
        "estimated {r} kbit/s on a 64 kbit/s link"
    );
    // It is stated in no Hello here (the test authenticator has none),
    // but it is kept: a restart finds it before any session.
    let a = m.restart("a").await;
    let kept = a.link_rate(&b_id).unwrap();
    assert_eq!(kept, Some(r), "the estimate outlives a restart");
}

/// A link with no delay to speak of reads "fast" (512 kbit/s): its uses in
/// the dial rules change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_fast_link_reads_fast() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(442, LinkProfile::perfect());
    m.add_node("a", params(), &[]);
    m.add_node("b", params(), &[]);
    let a = m.wait_started("a").await;
    m.wait_started("b").await;
    let b_id = id("b");
    m.wait(secs(20), "a's estimate of the link from b", || {
        a.link_rate(&b_id).ok().flatten().is_some()
    })
    .await;
    assert_eq!(a.link_rate(&b_id).unwrap(), Some(512.0));
}
