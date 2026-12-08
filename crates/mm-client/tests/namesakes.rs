//! Design v1.4 row 34 (a): mailbox ids are unique only per node, so what
//! the sender keeps per recipient is keyed by (home node, mailbox), never by
//! the mailbox alone. In the fake mesh a mailbox id comes from the local
//! part, so bob@south and bob@east are namesakes: one mailbox id on two
//! nodes. A receipt from one of them never counts for the other.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, ManualClock};
use mm_client::{Client, DeliveryState, Draft, Folder, LocalId, StatementKind};

fn state(a: &Client, id: LocalId, address: &str) -> DeliveryState {
    a.message(id)
        .unwrap()
        .recipients
        .into_iter()
        .find(|r| r.address == address)
        .unwrap()
        .state
}

#[test]
fn a_namesake_on_another_node_shares_no_receipts() {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "bob@east"] {
        node.add_user(user);
    }
    let clock = ManualClock::new(T0);
    let (alice, south) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut s) = (alice.open(&node), south.open(&node));
    let id = a
        .send(&Draft {
            read_receipt: true,
            ..draft("bob@south, bob@east", "Two Bobs", "Which one reads this?")
        })
        .unwrap();
    settle(&mut a);
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Accepted);
    assert_eq!(state(&a, id, "bob@east"), DeliveryState::Accepted);

    // Only bob@south has a device: its delivery receipt is its own.
    settle(&mut s);
    settle(&mut a);
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Delivered(1));
    assert_eq!(state(&a, id, "bob@east"), DeliveryState::Accepted);

    // And so is its read receipt.
    let inbox = s.list(Folder::Inbox).unwrap();
    s.open_message(inbox[0].id).unwrap();
    settle(&mut s);
    settle(&mut a);
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Read);
    assert_eq!(state(&a, id, "bob@east"), DeliveryState::Accepted);
}

/// A second device of the sender learns the message from its sent copy,
/// and keys its recipients by (home node, mailbox) too.
#[test]
fn a_second_device_keeps_namesakes_apart() {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "bob@east"] {
        node.add_user(user);
    }
    let clock = ManualClock::new(T0);
    let (laptop, desktop, south) = (
        Device::new("alice@north", &clock),
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let mut l = laptop.open(&node);
    l.send(&Draft {
        read_receipt: true,
        ..draft("bob@south, bob@east", "Two Bobs", "From the laptop.")
    })
    .unwrap();
    settle(&mut l);
    let mut s = south.open(&node);
    settle(&mut s);
    let inbox = s.list(Folder::Inbox).unwrap();
    s.open_message(inbox[0].id).unwrap();
    settle(&mut s);

    let mut d = desktop.open(&node);
    settle(&mut d);
    let sent = d.list(Folder::Sent).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(state(&d, sent[0].id, "bob@south"), DeliveryState::Read);
    assert_eq!(state(&d, sent[0].id, "bob@east"), DeliveryState::Accepted);
}

/// A bounce for one namesake is that namesake's alone.
#[test]
fn a_namesakes_bounce_fails_only_that_namesake() {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "bob@west"] {
        node.add_user(user);
    }
    let clock = ManualClock::new(T0);
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    // Alice looks bob@west up, then his mailbox closes.
    a.send(&draft("bob@west", "Hello", "First.")).unwrap();
    settle(&mut a);
    node.remove_user("bob@west");
    let id = a
        .send(&draft(
            "bob@south, bob@west",
            "Two Bobs",
            "One of you left.",
        ))
        .unwrap();
    settle(&mut a);
    assert!(
        matches!(state(&a, id, "bob@west"), DeliveryState::Failed(_)),
        "{:?}",
        state(&a, id, "bob@west")
    );
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Accepted);
}

/// Certified read (design §11.5) for two namesakes: each opens with its own
/// grants, and the sender holds each one's signed open under its own home.
#[test]
fn namesakes_each_open_certified_mail_for_themselves() {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "bob@east"] {
        node.add_user(user);
    }
    let clock = ManualClock::new(T0);
    let (alice, south, east) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
        Device::new("bob@east", &clock),
    );
    let (mut a, mut s, mut e) = (alice.open(&node), south.open(&node), east.open(&node));
    let id = a
        .send(&Draft {
            certified_read: true,
            ..draft("bob@south, bob@east", "Two Bobs", "Each of you signs.")
        })
        .unwrap();
    settle(&mut a);
    let m = a.message(id).unwrap().msg_id.unwrap();
    for bob in [&mut s, &mut e] {
        settle(bob);
        let inbox = bob.list(Folder::Inbox).unwrap();
        assert_eq!(inbox.len(), 1);
        bob.open_certified(inbox[0].id).unwrap();
        settle(bob);
        let d = bob.open_message(inbox[0].id).unwrap();
        assert_eq!(d.body, "Each of you signs.");
        settle(bob);
    }
    assert_eq!(node.open_requests().len(), 2);
    settle(&mut a);
    let mut homes: Vec<_> = a
        .receipts(&m)
        .unwrap()
        .into_iter()
        .filter(|r| r.kind == StatementKind::CertifiedOpen)
        .map(|r| r.home)
        .collect();
    homes.sort();
    homes.dedup();
    assert_eq!(homes.len(), 2, "{homes:?}");
    assert!(homes.iter().all(Option::is_some), "{homes:?}");
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Read);
    assert_eq!(state(&a, id, "bob@east"), DeliveryState::Read);
}

/// A bounce that names no mailbox is one destination node's answer for
/// its whole list of the message's recipients (§11.4 step 2, §10.5): it
/// fails that node's recipients alone, never those whose mail went to
/// another node, even while their acceptance is still on its way.
#[test]
fn a_bounce_of_one_nodes_list_fails_only_that_nodes_recipients() {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "carol@east", "dave@east"] {
        node.add_user(user);
        node.hold_acceptances(user);
    }
    let clock = ManualClock::new(T0);
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let id = a
        .send(&draft(
            "bob@south, carol@east, dave@east",
            "Three",
            "Two nodes.",
        ))
        .unwrap();
    settle(&mut a);
    let m = a.message(id).unwrap().msg_id.unwrap();
    for who in ["bob@south", "carol@east", "dave@east"] {
        assert_eq!(state(&a, id, who), DeliveryState::Sent, "{who}");
    }
    node.file_list_bounce("alice@north", "east", 13, &m);
    settle(&mut a);
    for who in ["carol@east", "dave@east"] {
        assert!(
            matches!(state(&a, id, who), DeliveryState::Failed(_)),
            "{who}: {:?}",
            state(&a, id, who)
        );
    }
    assert_eq!(state(&a, id, "bob@south"), DeliveryState::Sent);
    // A second device, which learns the message from its sent copy, reads
    // the bounce the same way.
    let desktop = Device::new("alice@north", &clock);
    let mut d = desktop.open(&node);
    settle(&mut d);
    let sent = d.list(Folder::Sent).unwrap();
    assert!(matches!(
        state(&d, sent[0].id, "dave@east"),
        DeliveryState::Failed(_)
    ));
    assert_eq!(state(&d, sent[0].id, "bob@south"), DeliveryState::Sent);
}
