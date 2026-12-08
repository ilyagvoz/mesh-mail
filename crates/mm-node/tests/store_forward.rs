//! Store-and-forward between real nodes over the fault harness: slow,
//! laggy, lossy and intermittent links, outages, restarts and cut
//! transfers. Every test checks that each message is filed exactly once.

mod common;

use std::collections::HashSet;

use common::*;
use mm_node::{Held, NodeParams, TestItem};
use mm_testkit::{BurstLoss, LinkProfile, Schedule};

fn params() -> NodeParams {
    NodeParams::for_tests()
}

/// Waits until every item is filed once at `node` and nowhere twice.
async fn wait_filed(
    m: &TestMesh,
    node: &str,
    ids: &[mm_node::ItemId],
    timeout: std::time::Duration,
) {
    let what = format!("{} items filed at {node}", ids.len());
    m.wait(timeout, &what, || {
        let h = m.node(node);
        ids.iter().all(|e| h.filed_count(e).unwrap_or(0) == 1)
    })
    .await;
}

/// Waits until a node holds nothing in its queue.
async fn wait_empty(m: &TestMesh, node: &str, timeout: std::time::Duration) {
    m.wait(timeout, &format!("{node}'s queue to drain"), || {
        m.node(node).queue_size().is_ok_and(|(n, _)| n == 0)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_nodes_over_a_severe_link_deliver_each_message_once() {
    let _t = TIMING.lock().await;
    // 800 ms each way (a severe link by RTT), 4 KiB/s, 5% loss.
    let m = TestMesh::new(11, LinkProfile::degraded());
    m.add_node("s1", params(), &[]);
    m.add_node("s2", params(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;

    let mut to_s2 = Vec::new();
    let mut to_s1 = Vec::new();
    for n in 0..8 {
        let a = mail("s1", "s2", 1, n, 1000);
        to_s2.push(m.node("s1").submit(&a).unwrap());
        let b = mail("s2", "s1", 1, n, 600);
        to_s1.push(m.node("s2").submit(&b).unwrap());
    }
    wait_filed(&m, "s2", &to_s2, secs(120)).await;
    wait_filed(&m, "s1", &to_s1, secs(120)).await;
    assert_eq!(m.node("s2").mailbox(&mailbox("s2", 1)).unwrap().len(), 8);
    assert_eq!(m.node("s1").mailbox(&mailbox("s1", 1)).unwrap().len(), 8);
    // Acceptances came back: the origins dropped their copies.
    wait_empty(&m, "s1", secs(120)).await;
    wait_empty(&m, "s2", secs(120)).await;
    for e in &to_s2 {
        assert_eq!(m.node("s1").lookup(e).unwrap(), Held::Delivered);
    }
    let up = m.mesh.net().stats("s1", "s2");
    assert!(
        up.dropped_loss > 0,
        "the link did lose packets\n{}",
        m.mesh.report()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_is_held_through_an_outage_and_delivered_after() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(12, LinkProfile::satellite());
    m.add_node("s1", params(), &[]);
    m.add_node("s2", params(), &[]);
    m.wait_started("s2").await;
    m.wait_connected("s1", "s2", secs(30)).await;

    // Pull s2's cable; the session dies once the idle timeout passes.
    m.mesh.set_offline("s2", true);
    let ids: Vec<_> = (0..10)
        .map(|n| m.node("s1").submit(&mail("s1", "s2", 2, n, 1500)).unwrap())
        .collect();
    let s1_id = id("s2");
    m.wait(secs(30), "s1 to notice the dead link", || {
        m.node("s1").connected().is_ok_and(|c| !c.contains(&s1_id))
    })
    .await;
    // s1 keeps trying: a dial to a silent peer fails only when its
    // handshake times out, which can take the link's idle timeout.
    m.wait(secs(30), "s1 to retry and fail at least once", || {
        m.node("s1").stats().is_ok_and(|s| s.dial_failures > 0)
    })
    .await;
    // Held, not lost and not delivered.
    assert_eq!(m.node("s1").queue_size().unwrap().0, 10);
    assert!(m.node("s2").mailbox(&mailbox("s2", 2)).unwrap().is_empty());

    m.mesh.set_offline("s2", false);
    wait_filed(&m, "s2", &ids, secs(90)).await;
    wait_empty(&m, "s1", secs(90)).await;
    assert_eq!(m.node("s2").mailbox(&mailbox("s2", 2)).unwrap().len(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_relay_with_custody_over_flapping_links() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(13, LinkProfile::satellite());
    // No direct link between s1 and s3: everything goes through s2.
    m.mesh.net().cut("s1", "s3");
    m.mesh
        .net()
        .set_profile_both("s2", "s3", LinkProfile::mobile().with_bandwidth(16 * 1024));
    m.add_node("s1", params(), &[("s3", &["s2"])]);
    m.add_node("s2", params(), &[]);
    m.add_node("s3", params(), &[("s1", &["s2"])]);
    for n in ["s1", "s2", "s3"] {
        m.wait_started(n).await;
    }
    // Intermittent: the first hop drops out every few seconds.
    m.mesh.net().schedule(
        "s1",
        "s2",
        Schedule::Flap {
            up: secs(4),
            down: ms(1500),
            jitter: ms(500),
        },
    );

    let mut to_s3 = Vec::new();
    let mut to_s1 = Vec::new();
    for n in 0..12 {
        to_s3.push(m.node("s1").submit(&mail("s1", "s3", 3, n, 2000)).unwrap());
    }
    for n in 0..4 {
        to_s1.push(m.node("s3").submit(&mail("s3", "s1", 3, n, 800)).unwrap());
    }
    wait_filed(&m, "s3", &to_s3, secs(150)).await;
    wait_filed(&m, "s1", &to_s1, secs(150)).await;
    // The relay handed everything on and kept nothing; the origins had
    // their acceptances back and dropped their copies.
    for n in ["s1", "s2", "s3"] {
        wait_empty(&m, n, secs(150)).await;
    }
    let relay = m.node("s2").stats().unwrap();
    assert!(relay.items_received >= 16, "{relay:?}");
    assert!(relay.custody_sent >= 16, "{relay:?}");
    assert!(relay.custody_received >= 16, "{relay:?}");
    assert_eq!(
        m.node("s3").stats().unwrap().items_filed,
        12 + 4 /* receipts */
    );
    let s1s3 = m.mesh.net().stats("s1", "s3");
    assert_eq!(s1s3.packets_out, 0, "nothing crossed the cut link");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_object_is_relayed_in_chunks_through_a_middle_node() {
    let _t = TIMING.lock().await;
    let link = LinkProfile::perfect()
        .with_latency(ms(150))
        .with_jitter(ms(30))
        .with_bandwidth(48 * 1024)
        .with_loss(0.01);
    let m = TestMesh::new(16, link);
    m.mesh.net().cut("s1", "s3");
    let mut p = params();
    p.chunk_size = 32 * 1024;
    m.add_node("s1", p.clone(), &[("s3", &["s2"])]);
    m.add_node("s2", p.clone(), &[]);
    m.add_node("s3", p.clone(), &[("s1", &["s2"])]);
    for n in ["s1", "s2", "s3"] {
        m.wait_started(n).await;
    }

    let data: Vec<u8> = (0..100 * 1024u32)
        .map(|i| (i.wrapping_mul(2_246_822_519) >> 11) as u8)
        .collect();
    let object = m.node("s1").put_blob(&data).unwrap();
    let root = object.root;
    let item = TestItem::mail(
        id("s1"),
        id("s3"),
        mailbox("s3", 2),
        now_ms() + 86_400_000,
        b"relayed attachment".to_vec(),
    )
    .with_chunks(vec![object]);
    let eid = m.node("s1").submit(&item.encode()).unwrap();

    // The relay fetches the chunks from s1, takes custody, and s3 fetches
    // them from the relay.
    wait_filed(&m, "s3", &[eid], secs(120)).await;
    assert_eq!(m.node("s3").blob(&root).unwrap().unwrap(), data);
    for n in ["s1", "s2", "s3"] {
        wait_empty(&m, n, secs(60)).await;
    }
    let relay = m.node("s2").stats().unwrap();
    assert!(relay.chunk_bytes_received >= data.len() as u64, "{relay:?}");
    assert!(
        relay.custody_sent >= 1 && relay.custody_received >= 1,
        "{relay:?}"
    );
    assert_eq!(m.mesh.net().stats("s1", "s3").packets_out, 0);
}

/// A holder's stored chunk size is its own cap on what it held of each
/// chunk, not the object's: the root fixes the chunk ids and their count,
/// not the size, and another item may have widened (or understated) it.
/// Here the holder split the object at 32 KiB while the item names 64 KiB.
/// The fetcher compares only the count with the holder's manifest, so the
/// object still travels; comparing the size too, a holder whose size an
/// item had widened refused every honest fetcher of that object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_with_another_chunk_size_still_serves_the_object() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(28, LinkProfile::perfect().with_latency(ms(50)));
    let mut p = params();
    p.chunk_size = 32 * 1024;
    m.add_node("s1", p.clone(), &[]);
    m.add_node("s3", p.clone(), &[]);
    for n in ["s1", "s3"] {
        m.wait_started(n).await;
    }
    let data: Vec<u8> = (0..100 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let held = m.node("s1").put_blob(&data).unwrap();
    assert_eq!((held.count, held.chunk_size), (4, 32 * 1024));
    let named = mm_node::chunks::ChunkRef {
        chunk_size: 64 * 1024,
        ..held
    };
    let item = TestItem::mail(
        id("s1"),
        id("s3"),
        mailbox("s3", 2),
        now_ms() + 86_400_000,
        b"attachment".to_vec(),
    )
    .with_chunks(vec![named]);
    let eid = m.node("s1").submit(&item.encode()).unwrap();
    wait_filed(&m, "s3", &[eid], secs(30)).await;
    assert_eq!(m.node("s3").blob(&held.root).unwrap().unwrap(), data);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_relay_takes_no_more_than_its_room_and_the_rest_waits() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(17, LinkProfile::satellite());
    m.mesh.net().cut("s1", "s3");
    let mut small = params();
    small.max_queue_bytes = 5_000;
    m.add_node("s1", params(), &[("s3", &["s2"])]);
    m.add_node("s2", small, &[]);
    m.add_node("s3", params(), &[("s1", &["s2"])]);
    for n in ["s1", "s2", "s3"] {
        m.wait_started(n).await;
    }
    m.mesh.set_offline("s3", true);
    let ids: Vec<_> = (0..8)
        .map(|n| m.node("s1").submit(&mail("s1", "s3", 1, n, 1500)).unwrap())
        .collect();
    m.wait(secs(60), "the relay to fill up", || {
        m.node("s2").queue_size().is_ok_and(|(n, _)| n >= 2)
    })
    .await;
    tokio::time::sleep(secs(4)).await;
    let (held, bytes) = m.node("s2").queue_size().unwrap();
    assert!(
        bytes <= 5_000,
        "the relay took {bytes} bytes in {held} items"
    );
    // What the relay had no room for is still at the origin.
    assert_eq!(m.node("s1").queue_size().unwrap().0, 8);

    m.mesh.set_offline("s3", false);
    wait_filed(&m, "s3", &ids, secs(120)).await;
    for n in ["s1", "s2", "s3"] {
        wait_empty(&m, n, secs(90)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resends_and_restarts_make_no_duplicates() {
    let _t = TIMING.lock().await;
    // Mobile: jitter, bursty loss, reordering and duplicated datagrams.
    let m = TestMesh::new(14, LinkProfile::mobile());
    let mut p = params();
    // Origins give up waiting for acceptance quickly, to force re-sends.
    p.e2e_timeout = secs(3);
    m.add_node("s1", p.clone(), &[]);
    m.add_node("s2", p.clone(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;

    let items: Vec<Vec<u8>> = (0..12).map(|n| mail("s1", "s2", 4, n, 900)).collect();
    let ids: Vec<_> = items
        .iter()
        .map(|i| m.node("s1").submit(i).unwrap())
        .collect();
    // Submitting the same bytes again changes nothing.
    for i in &items[..6] {
        m.node("s1").submit(i).unwrap();
    }
    assert_eq!(m.node("s1").queue_size().unwrap().0, 12);

    // Restart the receiver while mail is in flight, then the sender.
    m.wait(secs(60), "some mail to arrive", || {
        m.node("s2").stats().is_ok_and(|s| s.items_filed > 0)
    })
    .await;
    m.restart("s2").await;
    m.restart("s1").await;
    // Cut the link longer than the end-to-end timeout: the origin
    // re-sends what was not acknowledged yet.
    m.mesh.net().cut("s1", "s2");
    tokio::time::sleep(secs(7)).await;
    m.mesh.net().restore("s1", "s2");

    wait_filed(&m, "s2", &ids, secs(120)).await;
    wait_empty(&m, "s1", secs(120)).await;
    // Let any stray re-send arrive, then check again.
    tokio::time::sleep(secs(3)).await;
    let entries = m.node("s2").mailbox(&mailbox("s2", 4)).unwrap();
    assert_eq!(entries.len(), 12, "each message filed exactly once");
    let unique: HashSet<_> = entries.iter().map(|e| e.eid).collect();
    assert_eq!(unique.len(), 12);
    let seqs: Vec<u64> = entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (1..=12).collect::<Vec<_>>(), "gap-free mailbox log");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chunked_transfer_resumes_where_it_was_cut() {
    let _t = TIMING.lock().await;
    // 1.6 s RTT makes the link severe: 15 KiB pieces. 24 KiB/s.
    let link = LinkProfile::perfect()
        .with_latency(ms(800))
        .with_jitter(ms(50))
        .with_bandwidth(24 * 1024)
        .with_loss(0.01);
    let m = TestMesh::new(15, link);
    let mut p = params();
    p.chunk_size = 32 * 1024;
    m.add_node("s1", p.clone(), &[]);
    m.add_node("s2", p.clone(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;

    let data: Vec<u8> = (0..200 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let object = m.node("s1").put_blob(&data).unwrap();
    let root = object.root;
    let item = TestItem::mail(
        id("s1"),
        id("s2"),
        mailbox("s2", 5),
        now_ms() + 86_400_000,
        b"see attachment".to_vec(),
    )
    .with_chunks(vec![object]);
    let eid = m.node("s1").submit(&item.encode()).unwrap();

    // Let a good part arrive, then cut s2 off and restart it from disk.
    m.wait(secs(90), "a third of the attachment to arrive", || {
        m.node("s2")
            .blob_progress(&root)
            .is_ok_and(|b| b >= data.len() as u64 / 3)
    })
    .await;
    m.mesh.set_offline("s2", true);
    tokio::time::sleep(ms(300)).await;
    let held_at_cut = m.node("s2").blob_progress(&root).unwrap();
    assert!(held_at_cut > 0 && held_at_cut < data.len() as u64);
    let s2 = m.restart("s2").await;
    assert_eq!(
        s2.blob_progress(&root).unwrap(),
        held_at_cut,
        "partial chunks survive the restart"
    );
    tokio::time::sleep(secs(6)).await;
    m.mesh.set_offline("s2", false);

    wait_filed(&m, "s2", &[eid], secs(120)).await;
    assert_eq!(m.node("s2").blob(&root).unwrap().unwrap(), data);
    // After the restart s2 fetched exactly what it lacked: nothing held
    // before the cut came again.
    let after = m.node("s2").stats().unwrap().chunk_bytes_received;
    assert_eq!(held_at_cut + after, data.len() as u64);
    wait_empty(&m, "s1", secs(60)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_restarted_from_disk_keeps_its_queue() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(
        16,
        LinkProfile::satellite().with_burst_loss(BurstLoss::new(0.03, 3.0)),
    );
    m.add_node("s1", params(), &[]);
    m.add_node("s2", params(), &[]);
    m.wait_started("s1").await;
    m.wait_started("s2").await;
    m.mesh.set_offline("s2", true);
    let ids: Vec<_> = (0..10)
        .map(|n| m.node("s1").submit(&mail("s1", "s2", 6, n, 1200)).unwrap())
        .collect();

    let s1 = m.restart("s1").await;
    assert_eq!(s1.queue_size().unwrap().0, 10, "the queue is on disk");
    for e in &ids {
        assert!(s1.item_view(e).unwrap().is_some_and(|v| v.is_origin));
    }
    m.mesh.set_offline("s2", false);
    wait_filed(&m, "s2", &ids, secs(90)).await;
    wait_empty(&m, "s1", secs(90)).await;
}

/// A relay full of mail still takes the receipt that will drain it: mail
/// stops a sixteenth short of the room, receipts may use all of it
/// (review of the node links change, F4). The room is sized so that eight
/// mails would leave less than a receipt's size free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_full_of_mail_still_takes_receipts() {
    use mm_node::{ItemCodec, TestCodec};
    let _t = TIMING.lock().await;
    let codec = TestCodec;
    // The acceptance s1 will send back for `m` (same bytes as the node's).
    let m = mail("s3", "s1", 1, 0, 300);
    let m_id = item_id(&m);
    let r = codec
        .accept_receipt(m_id, &codec.parse(&m).unwrap(), id("s1"))
        .unwrap();
    let r_id = item_id(&r);
    let fill: Vec<Vec<u8>> = (0..12).map(|n| mail("s4", "s3", 1, n, 1200)).collect();
    let t = fill[0].len() as u64;
    assert!(fill.iter().all(|f| f.len() as u64 == t));
    assert!(
        t > 2 * r.len() as u64,
        "a mail is much larger than a receipt"
    );
    let room = 8 * t + r.len() as u64 - 1;

    let m_net = TestMesh::new(23, LinkProfile::satellite());
    for (a, b) in [
        ("s1", "s3"),
        ("s4", "s3"),
        ("s4", "s1"),
        ("s5", "s2"),
        ("s5", "s4"),
    ] {
        m_net.mesh.net().cut(a, b);
    }
    let mut relay = params();
    relay.max_queue_bytes = room;
    // Receipts from s1 to s3 go through s2; mail from s3 to s1 through s5,
    // so its delivery frees nothing at s2.
    m_net.add_node("s1", params(), &[("s3", &["s2"])]);
    m_net.add_node("s2", relay, &[]);
    m_net.add_node("s3", params(), &[("s1", &["s5"]), ("s4", &["s2"])]);
    m_net.add_node("s4", params(), &[("s3", &["s2"])]);
    m_net.add_node("s5", params(), &[]);
    for n in ["s1", "s2", "s3", "s4", "s5"] {
        m_net.wait_started(n).await;
    }
    // s1 is away while s3 sends it `m`, which waits at s5.
    m_net.mesh.set_offline("s1", true);
    assert_eq!(m_net.node("s3").submit(&m).unwrap(), m_id);
    m_net
        .wait(secs(60), "s5 to hold the mail for s1", || {
            m_net
                .node("s5")
                .lookup(&m_id)
                .is_ok_and(|h| matches!(h, Held::Item { .. }))
        })
        .await;
    // s3 goes away; s4 fills s2 with mail for it.
    m_net.mesh.set_offline("s3", true);
    let ids: Vec<_> = fill
        .iter()
        .map(|f| m_net.node("s4").submit(f).unwrap())
        .collect();
    m_net
        .wait(secs(90), "the relay to fill with mail", || {
            m_net.node("s2").queue_size().is_ok_and(|(n, _)| n >= 7)
        })
        .await;
    tokio::time::sleep(secs(5)).await;
    let (held, bytes) = m_net.node("s2").queue_size().unwrap();
    assert!(
        bytes <= room - room / 16,
        "mail stops short of the room: {bytes} bytes in {held} items, room {room}"
    );
    assert!(
        m_net.node("s4").queue_size().unwrap().0 > 0,
        "the relay is full"
    );

    // s1 comes back: it files `m` and sends its acceptance through the full relay.
    m_net.mesh.set_offline("s1", false);
    m_net
        .wait(secs(90), "the full relay to take the receipt", || {
            m_net
                .node("s2")
                .lookup(&r_id)
                .is_ok_and(|h| matches!(h, Held::Item { .. }))
        })
        .await;
    assert!(m_net.node("s2").queue_size().unwrap().1 <= room);

    // s3 comes back: the receipt ends its origin copy; all mail arrives.
    m_net.mesh.set_offline("s3", false);
    wait_filed(&m_net, "s3", &ids, secs(180)).await;
    m_net
        .wait(secs(90), "s3's origin copy to end", || {
            m_net
                .node("s3")
                .lookup(&m_id)
                .is_ok_and(|h| h == Held::Delivered)
        })
        .await;
    for n in ["s1", "s2", "s3", "s4", "s5"] {
        wait_empty(&m_net, n, secs(120)).await;
    }
}

/// Design v1.4 §10.7 (change-log row 2): an acceptance lost beyond a
/// relay that forwarded it comes back from that relay when the origin
/// re-sends, instead of the re-send being swallowed by its "have".
/// s1 → s4 → s2 → s3; the acceptance returns s3 → s2 → s4 and is lost
/// when s4 loses its disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_acceptance_lost_beyond_a_relay_comes_back_from_it() {
    use mm_node::{ItemCodec, TestCodec};
    let _t = TIMING.lock().await;
    let m = mail("s1", "s3", 1, 0, 500);
    let m_id = item_id(&m);
    let r = TestCodec
        .accept_receipt(m_id, &TestCodec.parse(&m).unwrap(), id("s3"))
        .unwrap();
    let r_id = item_id(&r);

    let net = TestMesh::new(29, LinkProfile::satellite());
    for (a, b) in [("s1", "s2"), ("s1", "s3"), ("s4", "s3")] {
        net.mesh.net().cut(a, b);
    }
    let mut p = params();
    p.e2e_timeout = secs(4);
    net.add_node("s1", p.clone(), &[("s3", &["s4"])]);
    net.add_node("s2", p.clone(), &[("s1", &["s4"])]);
    net.add_node("s3", p.clone(), &[("s1", &["s2"])]);
    net.add_node("s4", p.clone(), &[("s3", &["s2"]), ("s1", &[])]);
    for n in ["s1", "s2", "s3", "s4"] {
        net.wait_started(n).await;
    }
    net.mesh.set_offline("s3", true);
    net.node("s1").submit(&m).unwrap();
    net.wait(secs(60), "s2 to hold the mail", || {
        net.node("s2")
            .lookup(&m_id)
            .is_ok_and(|h| matches!(h, Held::Item { .. }))
    })
    .await;
    // s1 leaves; s3 comes back, files the mail and sends its acceptance,
    // which gets as far as s4.
    net.mesh.set_offline("s1", true);
    net.mesh.set_offline("s3", false);
    net.wait(secs(60), "s4 to hold the acceptance", || {
        net.node("s4")
            .lookup(&r_id)
            .is_ok_and(|h| matches!(h, Held::Item { .. }))
    })
    .await;
    // s4 has taken custody of it: s2 keeps no copy of the acceptance.
    net.wait(secs(60), "s2 to hand over the acceptance", || {
        net.node("s2")
            .lookup(&r_id)
            .is_ok_and(|h| h == Held::Unknown)
    })
    .await;
    assert_eq!(net.node("s2").lookup(&m_id).unwrap(), Held::Delivered);
    // s4 loses its disk: the acceptance is gone.
    std::fs::remove_dir_all(net.data_dir("s4")).unwrap();
    net.restart("s4").await;
    assert_eq!(net.node("s4").lookup(&r_id).unwrap(), Held::Unknown);

    // Nothing was re-sent yet: the relay's report is empty.
    assert!(net.node("s2").acceptances_resent().unwrap().is_empty());
    // s1 returns and re-sends; s2 answers "have" and sends the acceptance
    // again, which ends s1's copy.
    net.mesh.set_offline("s1", false);
    net.wait(secs(120), "s1's origin copy to end", || {
        net.node("s1")
            .lookup(&m_id)
            .is_ok_and(|h| h == Held::Delivered)
    })
    .await;
    assert_eq!(net.node("s3").filed_count(&m_id).unwrap(), 1);
    // The relay reports the re-send: the item it answered "have" for.
    let resent = net.node("s2").acceptances_resent().unwrap();
    assert!(resent.contains(&m_id), "s2 reports no re-send: {resent:?}");
    assert!(net.node("s2").stats().unwrap().acceptances_resent >= 1);
    assert!(net.node("s4").acceptances_resent().unwrap().is_empty());
    for n in ["s1", "s2", "s3", "s4"] {
        wait_empty(&net, n, secs(90)).await;
    }
}

/// Review F3: the neighbour an item came from goes away for good while the
/// destination is fetching the item's chunks from it. Another neighbour
/// holds the same object (here s4, which stored the same bytes), and the
/// destination completes the object from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunks_come_from_another_holder_when_their_source_is_gone() {
    let _t = TIMING.lock().await;
    let link = LinkProfile::perfect()
        .with_latency(ms(150))
        .with_jitter(ms(30))
        .with_bandwidth(24 * 1024);
    let m = TestMesh::new(17, link);
    // s1 – s2 – s3 – s4: mail goes s1 → s2 → s3; s4 talks only to s3.
    for (a, b) in [("s1", "s3"), ("s1", "s4"), ("s2", "s4")] {
        m.mesh.net().cut(a, b);
    }
    let mut p = params();
    p.chunk_size = 32 * 1024;
    m.add_node("s1", p.clone(), &[("s3", &["s2"])]);
    m.add_node("s2", p.clone(), &[]);
    m.add_node("s3", p.clone(), &[("s1", &["s2"])]);
    m.add_node("s4", p.clone(), &[]);
    for n in ["s1", "s2", "s3", "s4"] {
        m.wait_started(n).await;
    }

    let data: Vec<u8> = (0..200 * 1024u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 9) as u8)
        .collect();
    let object = m.node("s1").put_blob(&data).unwrap();
    assert_eq!(m.node("s4").put_blob(&data).unwrap(), object);
    let root = object.root;
    let item = TestItem::mail(
        id("s1"),
        id("s3"),
        mailbox("s3", 4),
        now_ms() + 86_400_000,
        b"attachment, source lost".to_vec(),
    )
    .with_chunks(vec![object]);
    // An item that misstates its object beyond what any Charter allows
    // (more chunks than 25 MiB holds) is refused before anything is
    // fetched for it.
    let misstated = TestItem::mail(
        id("s1"),
        id("s3"),
        mailbox("s3", 4),
        now_ms() + 86_400_000,
        b"misstated".to_vec(),
    )
    .with_chunks(vec![mm_node::chunks::ChunkRef {
        count: 1 << 40,
        ..object
    }]);
    assert!(m.node("s1").submit(&misstated.encode()).is_err());
    let eid = m.node("s1").submit(&item.encode()).unwrap();
    m.wait_connected("s3", "s4", secs(30)).await;

    // s3 is fetching from s2 when s2 goes away for good.
    m.wait(secs(90), "s3 to fetch a quarter of the object", || {
        m.node("s3")
            .blob_progress(&root)
            .is_ok_and(|b| b >= data.len() as u64 / 4)
    })
    .await;
    m.mesh.set_offline("s2", true);
    let held = m.node("s3").blob_progress(&root).unwrap();
    assert!(held < data.len() as u64, "cut too late: {held}");

    wait_filed(&m, "s3", &[eid], secs(120)).await;
    assert_eq!(m.node("s3").blob(&root).unwrap().unwrap(), data);
    let s3 = m.node("s3").stats().unwrap();
    assert!(s3.chunk_fallbacks >= 1, "{s3:?}");
}

/// Review F5 (design §10.5): mail that cannot reach its destination before
/// its ttl comes back to its sender as one Bounce, filed at the origin, and
/// the origin's copy goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undeliverable_mail_bounces_to_its_sender_at_ttl() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(18, LinkProfile::perfect().with_latency(ms(50)));
    m.add_node("s1", params(), &[]);
    m.add_node("s2", params(), &[]);
    m.wait_started("s1").await;
    m.mesh.set_offline("s2", true);
    let sender = mailbox("s1", 7);
    let item = TestItem::mail(
        id("s1"),
        id("s2"),
        mailbox("s2", 1),
        now_ms() + 3_000,
        b"never arrives".to_vec(),
    )
    .with_sender(sender);
    let eid = m.node("s1").submit(&item.encode()).unwrap();
    m.wait(secs(20), "the bounce to be filed for the sender", || {
        m.node("s1").mailbox(&sender).is_ok_and(|v| v.len() == 1)
    })
    .await;
    wait_empty(&m, "s1", secs(10)).await;
    tokio::time::sleep(secs(1)).await;
    let s1 = m.node("s1");
    let filed = s1.mailbox(&sender).unwrap();
    assert_eq!(filed.len(), 1, "exactly one bounce");
    assert!(
        TestItem::decode(&filed[0].body)
            .unwrap()
            .payload
            .ends_with(&eid.0)
    );
    assert_eq!(s1.stats().unwrap().bounced, 1);
}

/// A direct link that dies without a word: the session stays open until
/// its idle timeout (two minutes here, as a constrained link's five), but
/// once the peer has gone unheard for a few keep-alives, mail for it and
/// its acceptances go through the other neighbour instead of waiting on
/// the dead session. When the link comes back, the same session is used
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_goes_around_a_peer_gone_silent() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(37, LinkProfile::perfect().with_latency(ms(40)));
    let mut p = params();
    // Far longer than every wait below: only silence can end the wait.
    p.link.idle_timeout = Some(secs(120));
    p.server_idle_timeout = secs(120);
    p.link.keep_alive = Some(ms(500));
    m.add_node("s1", p.clone(), &[("s3", &["s2"])]);
    m.add_node("s2", p.clone(), &[]);
    m.add_node("s3", p.clone(), &[("s1", &["s2"])]);
    for n in ["s1", "s2", "s3"] {
        m.wait_started(n).await;
    }
    for (a, b) in [("s1", "s3"), ("s1", "s2"), ("s2", "s3")] {
        m.wait_connected(a, b, secs(30)).await;
        m.wait_connected(b, a, secs(30)).await;
    }
    // Ready both ways: a first message crosses the direct link.
    let first = m.node("s1").submit(&mail("s1", "s3", 3, 0, 300)).unwrap();
    wait_filed(&m, "s3", &[first], secs(30)).await;
    wait_empty(&m, "s1", secs(30)).await;
    assert_eq!(m.node("s2").stats().unwrap().items_received, 0);

    m.mesh.net().cut("s1", "s3");
    let to_s3: Vec<_> = (1..4)
        .map(|n| m.node("s1").submit(&mail("s1", "s3", 3, n, 300)).unwrap())
        .collect();
    let to_s1: Vec<_> = (0..2)
        .map(|n| m.node("s3").submit(&mail("s3", "s1", 1, n, 300)).unwrap())
        .collect();
    // Well inside the idle timeout, and inside one request timeout (15 s),
    // so what was offered down the dead session came back for s2 without
    // waiting for the offer to time out: both ways went through s2,
    // acceptances too.
    wait_filed(&m, "s3", &to_s3, secs(10)).await;
    wait_filed(&m, "s1", &to_s1, secs(10)).await;
    wait_empty(&m, "s1", secs(10)).await;
    wait_empty(&m, "s3", secs(10)).await;
    for n in ["s1", "s3"] {
        let st = m.node(n).stats().unwrap();
        assert!(st.sessions_silent >= 1, "{n}: {st:?}");
    }
    assert!(m.node("s2").stats().unwrap().items_received >= 3 + 2);
    // The dead session was not closed for its silence: it is still open.
    assert!(m.node("s1").connected().unwrap().contains(&id("s3")));

    // The link comes back: s1 hears s3 again on the same session, and
    // sends to it directly.
    m.mesh.net().restore("s1", "s3");
    let opened = m.node("s1").stats().unwrap().sessions_opened;
    let heard = |m: &TestMesh| m.mesh.net().stats("s3", "s1").packets_out;
    let before = heard(&m);
    m.wait(secs(60), "s1 to hear s3 again", || heard(&m) > before + 2)
        .await;
    // What was still crossing s2 (copies of what went back to the queue
    // at the silence, and their acceptances) settles first.
    tokio::time::sleep(secs(2)).await;
    wait_empty(&m, "s2", secs(30)).await;
    let relayed = m.node("s2").stats().unwrap().items_received;
    let last = m.node("s1").submit(&mail("s1", "s3", 3, 9, 300)).unwrap();
    wait_filed(&m, "s3", &[last], secs(30)).await;
    wait_empty(&m, "s1", secs(30)).await;
    assert_eq!(m.node("s2").stats().unwrap().items_received, relayed);
    assert_eq!(m.node("s1").stats().unwrap().sessions_opened, opened);
}

/// A direct link that dies in one direction only, s3 to s1. s1 hears
/// nothing from s3 and routes around it, as for a link cut both ways. s3
/// still hears s1's keep-alives, but s1 acknowledges nothing s3 sends, so
/// s3 routes its mail for s1 through s2 too, well inside the idle timeout,
/// instead of offering it down the dead direction again and again. When
/// the direction comes back, both use the same session again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_goes_around_a_link_dead_one_way() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(37, LinkProfile::perfect().with_latency(ms(40)));
    let mut p = params();
    // Far longer than every wait below: only the rule can end the wait.
    p.link.idle_timeout = Some(secs(120));
    p.server_idle_timeout = secs(120);
    p.link.keep_alive = Some(ms(500));
    m.add_node("s1", p.clone(), &[("s3", &["s2"])]);
    m.add_node("s2", p.clone(), &[]);
    m.add_node("s3", p.clone(), &[("s1", &["s2"])]);
    for n in ["s1", "s2", "s3"] {
        m.wait_started(n).await;
    }
    for (a, b) in [("s1", "s3"), ("s1", "s2"), ("s2", "s3")] {
        m.wait_connected(a, b, secs(30)).await;
        m.wait_connected(b, a, secs(30)).await;
    }
    // Ready both ways: a message each way crosses the direct link.
    let first = m.node("s1").submit(&mail("s1", "s3", 3, 0, 300)).unwrap();
    let back = m.node("s3").submit(&mail("s3", "s1", 1, 9, 300)).unwrap();
    wait_filed(&m, "s3", &[first], secs(30)).await;
    wait_filed(&m, "s1", &[back], secs(30)).await;
    wait_empty(&m, "s1", secs(30)).await;
    wait_empty(&m, "s3", secs(30)).await;
    assert_eq!(m.node("s2").stats().unwrap().items_received, 0);

    m.mesh.net().set_link_up("s3", "s1", false);
    let to_s3: Vec<_> = (1..4)
        .map(|n| m.node("s1").submit(&mail("s1", "s3", 3, n, 300)).unwrap())
        .collect();
    let to_s1: Vec<_> = (0..2)
        .map(|n| m.node("s3").submit(&mail("s3", "s1", 1, n, 300)).unwrap())
        .collect();
    // Well inside the idle timeout, and inside one request timeout (15 s):
    // both ways went through s2, acceptances too.
    wait_filed(&m, "s3", &to_s3, secs(10)).await;
    wait_filed(&m, "s1", &to_s1, secs(10)).await;
    wait_empty(&m, "s1", secs(10)).await;
    wait_empty(&m, "s3", secs(10)).await;
    let st1 = m.node("s1").stats().unwrap();
    let st3 = m.node("s3").stats().unwrap();
    assert!(st1.sessions_silent >= 1, "s1: {st1:?}");
    // s3 still hears s1: it routed around s1 because s1 stopped
    // acknowledging, not for silence.
    assert_eq!(st3.sessions_silent, 0, "s3: {st3:?}");
    assert!(st3.sessions_deaf >= 1, "s3: {st3:?}");
    assert!(m.node("s2").stats().unwrap().items_received >= 3 + 2);
    // The session was not closed: it is still open at both ends.
    assert!(m.node("s1").connected().unwrap().contains(&id("s3")));
    assert!(m.node("s3").connected().unwrap().contains(&id("s1")));

    // The direction comes back: both route through the same session again.
    m.mesh.net().set_link_up("s3", "s1", true);
    let opened = (
        m.node("s1").stats().unwrap().sessions_opened,
        m.node("s3").stats().unwrap().sessions_opened,
    );
    m.wait(secs(60), "s1 and s3 to route to each other again", || {
        m.node("s1").routable().unwrap().contains(&id("s3"))
            && m.node("s3").routable().unwrap().contains(&id("s1"))
    })
    .await;
    // What was still crossing s2 (copies of what went back to the queue,
    // and their acceptances) settles first.
    tokio::time::sleep(secs(2)).await;
    wait_empty(&m, "s2", secs(30)).await;
    let relayed = m.node("s2").stats().unwrap().items_received;
    let last = m.node("s1").submit(&mail("s1", "s3", 3, 8, 300)).unwrap();
    let reply = m.node("s3").submit(&mail("s3", "s1", 1, 8, 300)).unwrap();
    wait_filed(&m, "s3", &[last], secs(30)).await;
    wait_filed(&m, "s1", &[reply], secs(30)).await;
    wait_empty(&m, "s1", secs(30)).await;
    wait_empty(&m, "s3", secs(30)).await;
    assert_eq!(m.node("s2").stats().unwrap().items_received, relayed);
    assert_eq!(m.node("s1").stats().unwrap().sessions_opened, opened.0);
    assert_eq!(m.node("s3").stats().unwrap().sessions_opened, opened.1);
}
