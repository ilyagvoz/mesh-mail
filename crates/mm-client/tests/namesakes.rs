//! Design v1.4 row 34 (a): mailbox ids are unique only per node, so what
//! the sender keeps per recipient is keyed by (home node, mailbox), never by
//! the mailbox alone. In the fake mesh a mailbox id comes from the local
//! part, so bob@south and bob@east are namesakes: one mailbox id on two
//! nodes. A receipt from one of them never counts for the other.

mod common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, ManualClock};
use mm_client::{Client, DeliveryState, Draft, Folder, LocalId};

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
