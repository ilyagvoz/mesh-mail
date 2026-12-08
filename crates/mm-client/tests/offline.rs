//! The client works with no link to its node, and catches up when the link
//! returns, without sending anything twice.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, Fault, ManualClock, Op};
use mm_client::{Backoff, Connectivity, DeliveryState, Folder, OutboxState};

fn mesh() -> (FakeNode, ManualClock) {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "carol@east"] {
        node.add_user(user);
    }
    (node, ManualClock::new(T0))
}

#[test]
fn compose_and_search_work_with_the_node_unreachable() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut client = alice.open(&node);
    // Alice has written to Bob before, so his keys are held offline.
    client
        .add_directory_records(&[node.add_user("bob@south")])
        .unwrap();
    node.set_reachable(false);

    let id = client
        .send(&draft(
            "Bob@South",
            "Quarterly plan",
            "Draft of the river crossing schedule.",
        ))
        .unwrap();
    client
        .send(&draft("carol@east", "Lunch", "Thursday at the mill?"))
        .unwrap();
    let saved = client
        .save_draft(&draft("", "Unfinished", "notes about the ferry"))
        .unwrap();

    let report = client.sync().unwrap();
    assert!(report.attempted);
    assert!(report.error.is_some());
    assert!(matches!(
        client.connectivity(),
        Connectivity::Offline { .. }
    ));

    let outbox = client.list(Folder::Outbox).unwrap();
    assert_eq!(outbox.len(), 2);
    assert!(client.list(Folder::Sent).unwrap().is_empty());
    let bob_msg = client.message(id).unwrap();
    assert_eq!(bob_msg.to, ["bob@south"]);
    assert_eq!(
        bob_msg.outbox,
        Some(OutboxState::Sealed),
        "Bob's keys are known: sealed offline"
    );
    assert!(bob_msg.msg_id.is_some());
    let carol_msg = &outbox.iter().find(|m| m.subject == "Lunch").unwrap();
    assert_eq!(
        client.message(carol_msg.id).unwrap().outbox,
        Some(OutboxState::AwaitingKeys {
            missing: vec!["carol@east".into()]
        }),
        "Carol's keys are not held yet"
    );
    assert_eq!(carol_msg.delivery, Some(DeliveryState::Waiting));

    // Search: by subject word, body word prefix, recipient, case-insensitively.
    assert_eq!(client.search("quarterly").unwrap().len(), 1);
    assert_eq!(client.search("RIV").unwrap()[0].id, id);
    assert_eq!(client.search("carol").unwrap().len(), 1);
    assert_eq!(client.search("thursday mill").unwrap().len(), 1);
    assert!(client.search("thursday ferry").unwrap().is_empty());
    assert!(client.search("\"(*").unwrap().is_empty());

    let drafts = client.drafts().unwrap();
    assert_eq!(drafts.len(), 1);
    assert_eq!(drafts[0].id, Some(saved));
    assert_eq!(node.calls(Op::Submit), 0);
}

#[test]
fn outbox_drains_when_the_link_returns_with_no_duplicates() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let bob = Device::new("bob@south", &clock);
    let mut a = alice.open(&node);
    node.set_reachable(false);
    for i in 0..3 {
        a.send(&draft("bob@south", &format!("note {i}"), "offline"))
            .unwrap();
    }
    // Several failed passes: each one counts, and the wait before the next
    // try is drawn from a range that doubles each time (§8.7).
    let mut last_next = 0;
    for n in 1..=4u32 {
        let report = a.sync_now().unwrap();
        assert!(report.error.is_some());
        let Connectivity::Offline { next_try_ms, .. } = a.connectivity().clone() else {
            panic!("expected offline");
        };
        let retry = a.retry_state().unwrap();
        assert_eq!(retry.failures, n);
        assert_eq!(retry.next_attempt_ms, next_try_ms);
        assert!(next_try_ms - T0 <= Backoff::ceiling_ms(a.params(), n));
        last_next = next_try_ms;
    }
    // While the wait runs, sync() does not even try.
    let lookups = node.calls(Op::Lookup);
    node.set_reachable(true);
    clock.set_ms(last_next.saturating_sub(1).max(T0));
    if !a.sync().unwrap().attempted {
        assert_eq!(node.calls(Op::Lookup), lookups);
    }
    clock.set_ms(last_next + 1);

    // The first submit is carried out by the node but its reply is lost:
    // the client must resend the same bytes and get the same receipt.
    node.inject(Op::Submit, Fault::LoseReply);
    let report = a.sync().unwrap();
    assert!(report.error.is_some(), "the lost reply halts the pass");
    clock.advance_ms(60 * 60 * 1000);
    settle(&mut a);
    assert!(a.connectivity().is_online());
    assert!(a.list(Folder::Outbox).unwrap().is_empty());
    let sent = a.list(Folder::Sent).unwrap();
    assert_eq!(sent.len(), 3);
    for m in &sent {
        assert_eq!(node.times_filed(&m.msg_id.unwrap(), "bob@south"), 1);
    }
    assert_eq!(node.filed_for("bob@south"), 3);

    let mut b = bob.open(&node);
    settle(&mut b);
    let inbox = b.list(Folder::Inbox).unwrap();
    assert_eq!(inbox.len(), 3);
    assert!(inbox.iter().all(|m| !m.locked));
    // Alice now sees Bob's device signed for each.
    settle(&mut a);
    for m in a.list(Folder::Sent).unwrap() {
        assert_eq!(
            m.delivery,
            Some(DeliveryState::Delivered(1)),
            "{}",
            m.subject
        );
    }
}

#[test]
fn a_restart_keeps_the_mailbox_drafts_and_outbox() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let bob = Device::new("bob@south", &clock);
    node.deliver_from(
        "bob@south",
        &["alice@north"],
        "Seeds",
        "The barley seed arrived.",
        false,
    );
    {
        let mut a = alice.open(&node);
        settle(&mut a);
        assert_eq!(a.list(Folder::Inbox).unwrap().len(), 1);
        node.set_reachable(false);
        a.send(&draft("bob@south", "Thanks", "Got the seed."))
            .unwrap();
        a.save_draft(&draft("carol@east", "Later", "half-written"))
            .unwrap();
        let first = a.list(Folder::Inbox).unwrap()[0].id;
        a.open_message(first).unwrap();
    } // the app quits

    let mut a = alice.open(&node);
    let inbox = a.list(Folder::Inbox).unwrap();
    assert_eq!(inbox.len(), 1);
    assert!(inbox[0].seen);
    assert_eq!(
        a.message(inbox[0].id).unwrap().body,
        "The barley seed arrived."
    );
    assert_eq!(a.search("barley").unwrap().len(), 1);
    assert_eq!(a.list(Folder::Outbox).unwrap().len(), 1);
    assert_eq!(a.drafts().unwrap().len(), 1);
    let cursor = a.sync_state().unwrap().unwrap();
    assert_eq!(cursor.seq, node.log_len("alice@north"));

    // Back online after the restart: the outbox drains once.
    node.set_reachable(true);
    settle(&mut a);
    assert!(a.list(Folder::Outbox).unwrap().is_empty());
    let mut b = bob.open(&node);
    settle(&mut b);
    assert_eq!(b.search("thanks").unwrap().len(), 1);
    assert_eq!(node.filed_for("bob@south"), 1);
}

#[test]
fn a_crash_after_the_node_took_the_submission_does_not_send_twice() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    {
        let mut a = alice.open(&node);
        a.add_directory_records(&[node.add_user("bob@south")])
            .unwrap();
        a.send(&draft("bob@south", "once", "only once")).unwrap();
        node.inject(Op::Submit, Fault::LoseReply);
        let report = a.sync_now().unwrap();
        assert!(report.error.is_some());
    } // crash before the receipt arrived
    let mut a = alice.open(&node);
    settle(&mut a);
    let sent = a.list(Folder::Sent).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(node.times_filed(&sent[0].msg_id.unwrap(), "bob@south"), 1);
    // The receipt came back through the log, or by resubmitting the same
    // bytes; either way the node took it once.
    assert!(node.calls(Op::Submit) <= 2);
}

#[test]
fn sync_resumes_from_its_cursor_after_a_cut() {
    let (node, clock) = mesh();
    for i in 0..40 {
        node.deliver_from(
            "bob@south",
            &["alice@north"],
            &format!("batch {i}"),
            "payload",
            false,
        );
    }
    let mut alice = Device::new("alice@north", &clock);
    alice.params.pull_max_items = 5;
    let mut a = alice.open(&node);
    node.cut_after_pulls(3);
    let report = a.sync_now().unwrap();
    assert!(report.error.is_some());
    assert_eq!(
        report.pulled, 15,
        "three pages of five applied before the cut"
    );
    assert_eq!(a.sync_state().unwrap().unwrap().seq, 15);
    let pulls_before = node.calls(Op::Pull);

    node.set_reachable(true);
    settle(&mut a);
    let inbox = a.list(Folder::Inbox).unwrap();
    assert_eq!(inbox.len(), 40);
    assert!(inbox.iter().all(|m| !m.locked));
    let mut subjects: Vec<_> = inbox.iter().map(|m| m.subject.clone()).collect();
    subjects.sort();
    subjects.dedup();
    assert_eq!(subjects.len(), 40);
    // 25 entries left at 5 a page: 5 pages, plus empty checks while settling.
    assert!(node.calls(Op::Pull) - pulls_before <= 5 + 4);
    assert_eq!(node.acked("alice@north"), node.log_len("alice@north"));
}

#[test]
fn an_expired_cursor_resyncs_without_doubling_mail() {
    let (node, clock) = mesh();
    for i in 0..5 {
        node.deliver_from("bob@south", &["alice@north"], &format!("m{i}"), "x", false);
    }
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    settle(&mut a);
    assert_eq!(a.list(Folder::Inbox).unwrap().len(), 5);
    node.compact("alice@north");
    node.deliver_from("bob@south", &["alice@north"], "after", "x", false);
    settle(&mut a);
    assert_eq!(a.list(Folder::Inbox).unwrap().len(), 6);
}

#[test]
fn a_busy_node_sets_a_floor_on_the_wait() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    node.inject(
        Op::Pull,
        Fault::Busy {
            retry_after_ms: 120_000,
        },
    );
    let report = a.sync_now().unwrap();
    assert!(report.error.unwrap().contains("busy"));
    clock.advance_ms(119_000);
    assert!(!a.sync().unwrap().attempted);
    clock.advance_ms(2_000_000);
    assert!(a.sync().unwrap().attempted);
}

#[test]
fn working_offline_makes_no_contact() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    a.set_work_offline(true);
    a.send(&draft("bob@south", "held", "until I say")).unwrap();
    assert!(!a.sync_now().unwrap().attempted);
    assert_eq!(node.calls(Op::Lookup) + node.calls(Op::Pull), 0);
    assert_eq!(a.connectivity(), &Connectivity::WorkingOffline);
    a.set_work_offline(false);
    settle(&mut a);
    assert_eq!(a.list(Folder::Sent).unwrap().len(), 1);
}
