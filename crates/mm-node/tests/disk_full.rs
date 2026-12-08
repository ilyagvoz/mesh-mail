//! A full disk (design §19.3 step 7) with real failing writes: while the
//! fault is on, every SQLite write under the node's data directory fails
//! with SQLITE_FULL (`mm-faultdisk`). The node answers busy, keeps nothing
//! half written, loses nothing, and takes the mail once space returns.
//! Over a perfect link, so fast. Needs the `fault-hooks` feature, which
//! the workspace's test build turns on (mm-acceptance asks for it).

#![cfg(feature = "fault-hooks")]

use crate::node_common::*;
use mm_node::{Held, NodeParams};
use mm_testkit::LinkProfile;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_disk_refuses_mail_loses_none_and_recovers() {
    let m = TestMesh::new(41, LinkProfile::default());
    m.add_node("s1", NodeParams::for_tests(), &[]);
    m.add_node("s2", NodeParams::for_tests(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;
    m.wait_connected("s1", "s2", secs(10)).await;

    let s2 = m.node("s2");
    s2.set_disk_full(true).unwrap();
    // Full: s2 cannot even take its own users' mail in.
    assert!(s2.submit(&mail("s2", "s1", 1, 99, 300)).is_err());
    let ids: Vec<_> = (0..4)
        .map(|n| m.node("s1").submit(&mail("s1", "s2", 1, n, 1500)).unwrap())
        .collect();
    m.wait(secs(10), "s2 to answer busy", || {
        s2.busy_answers().is_ok_and(|n| n > 0)
    })
    .await;
    assert!(s2.refused_writes().unwrap() > 0, "no write really failed");
    // Nothing filed, and the sender kept every copy.
    for e in &ids {
        assert_eq!(s2.filed_count(e).unwrap(), 0);
        assert_eq!(s2.lookup(e).unwrap(), Held::Unknown);
    }
    assert_eq!(m.node("s1").queue_size().unwrap().0, 4);
    s2.check_store().unwrap();

    s2.set_disk_full(false).unwrap();
    m.wait(secs(20), "every item filed once at s2", || {
        ids.iter().all(|e| s2.filed_count(e).unwrap_or(0) == 1)
    })
    .await;
    m.wait(secs(20), "acceptances back at s1", || {
        m.node("s1").queue_size().is_ok_and(|(n, _)| n == 0)
    })
    .await;
    assert_eq!(s2.mailbox(&mailbox("s2", 1)).unwrap().len(), 4);
    s2.check_store().unwrap();
    // And s2 sends again.
    let back = s2.submit(&mail("s2", "s1", 1, 7, 300)).unwrap();
    m.wait(secs(20), "s2's mail filed at s1", || {
        m.node("s1").filed_count(&back).unwrap_or(0) == 1
    })
    .await;
}

/// A server restarted while its disk is still full comes up: opening its
/// store writes nothing, so the full disk cannot stop the start. Mail sent
/// to it meanwhile waits at the sender, and is filed once space returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_on_a_full_disk_starts_and_recovers() {
    let m = TestMesh::new(44, LinkProfile::default());
    m.add_node("s1", NodeParams::for_tests(), &[]);
    m.add_node("s2", NodeParams::for_tests(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;
    m.wait_connected("s1", "s2", secs(10)).await;
    let before = m.node("s1").submit(&mail("s1", "s2", 1, 1, 300)).unwrap();
    m.wait(secs(10), "the first mail filed at s2", || {
        m.node("s2").filed_count(&before).unwrap_or(0) == 1
    })
    .await;
    // Its acceptance back at s1 too, so the restart owes s1 nothing (an
    // acceptance left unsent goes again only at a later resend).
    m.wait(secs(10), "the first acceptance back at s1", || {
        m.node("s1").queue_size().is_ok_and(|(n, _)| n == 0)
    })
    .await;

    m.node("s2").set_disk_full(true).unwrap();
    let s2 = m.restart("s2").await;
    assert!(s2.is_running(), "s2 did not start on a full disk");
    // The full disk is still in force for the new run.
    let refused = s2.refused_writes().unwrap();
    match s2.submit(&mail("s2", "s1", 1, 99, 300)) {
        Err(mm_node::NodeError::Store(e)) => assert!(e.disk_full(), "{e}"),
        r => panic!("a write on a full disk: {r:?}"),
    }
    assert!(
        s2.refused_writes().unwrap() > refused,
        "no write really failed"
    );
    // What it held before is still there to read.
    assert_eq!(s2.filed_count(&before).unwrap(), 1);
    let ids: Vec<_> = (2..5)
        .map(|n| m.node("s1").submit(&mail("s1", "s2", 1, n, 1500)).unwrap())
        .collect();
    m.wait_connected("s1", "s2", secs(10)).await;
    m.wait(secs(10), "s2 to answer busy", || {
        s2.busy_answers().is_ok_and(|n| n > 0)
    })
    .await;
    for e in &ids {
        assert_eq!(s2.filed_count(e).unwrap(), 0);
    }
    s2.check_store().unwrap();

    s2.set_disk_full(false).unwrap();
    m.wait(secs(20), "every item filed once at s2", || {
        ids.iter().all(|e| s2.filed_count(e).unwrap_or(0) == 1)
    })
    .await;
    m.wait(secs(20), "acceptances back at s1", || {
        m.node("s1").queue_size().is_ok_and(|(n, _)| n == 0)
    })
    .await;
    assert_eq!(s2.mailbox(&mailbox("s2", 1)).unwrap().len(), 4);
    s2.check_store().unwrap();
}
