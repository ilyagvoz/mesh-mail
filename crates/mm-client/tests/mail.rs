//! Mail between clients: receipts, rejections, Bcc, large bodies, key
//! lookups and a second device.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, ManualClock, Op};
use mm_client::{ClientError, DeliveryState, Draft, Folder, KeyVault, OutboxState, SignatureState};

fn mesh() -> (FakeNode, ManualClock) {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "carol@east"] {
        node.add_user(user);
    }
    (node, ManualClock::new(T0))
}

#[test]
fn receipts_move_from_sent_to_read() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let id = a
        .send(&Draft {
            read_receipt: true,
            ..draft("bob@south", "Signed for", "Please confirm.")
        })
        .unwrap();
    settle(&mut a);
    let status = |a: &mm_client::Client| a.message(id).unwrap().recipients[0].state.clone();
    assert_eq!(status(&a), DeliveryState::Accepted);

    settle(&mut b);
    settle(&mut a);
    assert_eq!(status(&a), DeliveryState::Delivered(1));

    let incoming = b.list(Folder::Inbox).unwrap();
    assert_eq!(incoming.len(), 1);
    assert_eq!(incoming[0].signature, SignatureState::Verified);
    assert!(!incoming[0].seen);
    // Bob reads it offline; the receipt waits, then goes out.
    node.set_user_reachable("bob@south", false);
    let shown = b.open_message(incoming[0].id).unwrap();
    assert_eq!(shown.body, "Please confirm.");
    assert!(shown.read_receipt_requested && shown.read_receipt_sent);
    settle(&mut a);
    assert_eq!(status(&a), DeliveryState::Delivered(1));
    node.set_user_reachable("bob@south", true);
    settle(&mut b);
    // Opening again sends nothing more.
    b.open_message(incoming[0].id).unwrap();
    settle(&mut b);
    assert_eq!(node.calls(Op::SendReceipt), 1);
    settle(&mut a);
    assert_eq!(status(&a), DeliveryState::Read);
    assert_eq!(
        a.list(Folder::Sent).unwrap()[0].delivery,
        Some(DeliveryState::Read)
    );
}

#[test]
fn a_bad_wrap_is_rejected_with_a_signed_reason() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    node.tamper_next_wrap();
    let id = a.send(&draft("bob@south", "junk", "unopenable")).unwrap();
    settle(&mut a);
    settle(&mut b);
    let inbox = b.list(Folder::Inbox).unwrap();
    assert!(inbox[0].locked);
    let detail = b.message(inbox[0].id).unwrap();
    assert!(detail.locked_reason.unwrap().contains("code 2"));
    assert!(matches!(detail.signature, SignatureState::Invalid(_)));
    // Shown as unverified with the code it sent (§11.4 step 7), and from
    // nobody: nothing proves who sent what does not open.
    assert_eq!(detail.rejected_code, Some(2));
    assert_eq!(detail.from, "");
    assert!(
        b.search("unopenable").unwrap().is_empty(),
        "nothing unopened is indexed"
    );
    settle(&mut a);
    let state = a.message(id).unwrap().recipients[0].state.clone();
    assert!(
        matches!(state, DeliveryState::Failed(ref why) if why.contains("code 2")),
        "{state:?}"
    );
}

#[test]
fn a_wrong_key_from_the_node_is_rejected_after_delivery() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    a.send(&draft("bob@south", "x", "y")).unwrap();
    settle(&mut a);
    node.tamper_next_grant();
    settle(&mut b);
    let detail = b.message(b.list(Folder::Inbox).unwrap()[0].id).unwrap();
    assert!(detail.locked_reason.unwrap().contains("code 4"));
    assert_eq!(detail.rejected_code, Some(4));
}

/// Status 8 on a Release says the DeliveryReceipt itself is wrong for the
/// filing; the device sends the same stored bytes every time, so it stops
/// asking. A status that may pass (15) is asked again.
#[test]
fn a_release_refused_as_invalid_is_not_asked_again() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    a.send(&draft("bob@south", "x", "y")).unwrap();
    settle(&mut a);
    node.refuse_next_release(8);
    settle(&mut b);
    settle(&mut b);
    assert_eq!(node.calls(Op::Release), 1, "asked again after status 8");
    let detail = b.message(b.list(Folder::Inbox).unwrap()[0].id).unwrap();
    assert!(detail.locked_reason.unwrap().contains("status 8"));
    assert_eq!(
        detail.rejected_code, None,
        "a refused release is no rejection"
    );

    a.send(&draft("bob@south", "x", "z")).unwrap();
    settle(&mut a);
    node.refuse_next_release(15);
    settle(&mut b);
    settle(&mut b);
    assert_eq!(node.calls(Op::Release), 3);
    let opened = b
        .list(Folder::Inbox)
        .unwrap()
        .iter()
        .filter(|m| !m.locked)
        .count();
    assert_eq!(opened, 1);
}

#[test]
fn bcc_recipients_get_their_own_variant_and_stay_hidden() {
    let (node, clock) = mesh();
    let devices: Vec<Device> = ["alice@north", "bob@south", "carol@east"]
        .iter()
        .map(|u| Device::new(u, &clock))
        .collect();
    let mut clients: Vec<_> = devices.iter().map(|d| d.open(&node)).collect();
    let id = clients[0]
        .send(&Draft {
            bcc: "carol@east".into(),
            ..draft("bob@south", "Surprise party", "Don't tell.")
        })
        .unwrap();
    for c in &mut clients {
        settle(c);
    }
    let bob_view = clients[1]
        .message(clients[1].list(Folder::Inbox).unwrap()[0].id)
        .unwrap();
    assert_eq!(bob_view.to, ["bob@south"]);
    assert!(!format!("{bob_view:?}").contains("carol"));
    assert_eq!(clients[2].list(Folder::Inbox).unwrap().len(), 1);
    settle(&mut clients[0]);
    let sent = clients[0].message(id).unwrap();
    assert_eq!(sent.recipients.len(), 2);
    assert!(
        sent.recipients
            .iter()
            .all(|r| r.state == DeliveryState::Delivered(1)),
        "{sent:?}"
    );
}

#[test]
fn a_large_body_is_uploaded_before_it_is_submitted() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = "long line of the report. ".repeat(2_000);
    a.send(&draft("bob@south", "Report", &body)).unwrap();
    settle(&mut a);
    assert_eq!(node.calls(Op::PutBlob), 1);
    settle(&mut b);
    let got = b.message(b.list(Folder::Inbox).unwrap()[0].id).unwrap();
    assert_eq!(got.body, body);
}

#[test]
fn unknown_recipients_wait_for_keys_and_known_ones_are_looked_up() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let ok = a
        .send(&draft("carol@east", "hello", "first contact"))
        .unwrap();
    let nobody = a
        .send(&draft("dave@west", "hello?", "anyone there"))
        .unwrap();
    settle(&mut a);
    assert_eq!(a.message(ok).unwrap().folder, Folder::Sent);
    assert_eq!(
        a.message(nobody).unwrap().outbox,
        Some(OutboxState::AwaitingKeys {
            missing: vec!["dave@west".into()]
        })
    );
    // Dave joins later; the next pass finds him and sends.
    node.add_user("dave@west");
    settle(&mut a);
    assert_eq!(a.message(nobody).unwrap().folder, Folder::Sent);
}

#[test]
fn a_second_device_sees_mail_sent_from_the_first() {
    let (node, clock) = mesh();
    let laptop = Device::new("alice@north", &clock);
    let desktop = Device::new("alice@north", &clock);
    let mut l = laptop.open(&node);
    l.send(&draft("bob@south", "from the laptop", "hi"))
        .unwrap();
    settle(&mut l);
    let mut d = desktop.open(&node);
    settle(&mut d);
    let sent = d.list(Folder::Sent).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].subject, "from the laptop");
    assert_eq!(d.search("laptop").unwrap().len(), 1);
    assert_eq!(
        l.list(Folder::Sent).unwrap().len(),
        1,
        "no duplicate on the first device"
    );
}

#[test]
fn bad_drafts_are_refused_with_a_reason() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let cases = [
        (draft("", "s", "b"), "recipient"),
        (draft("bob", "s", "b"), "name@server"),
        (
            draft("bob@south", &"x".repeat(999), "b"),
            "subject is too long",
        ),
        (draft("bob@south", "two\nlines", "b"), "one line"),
    ];
    for (d, needle) in cases {
        let err = a.send(&d).unwrap_err();
        assert!(
            err.to_string().contains(needle),
            "{err} should mention {needle}"
        );
    }
    assert!(a.list(Folder::Outbox).unwrap().is_empty());
    assert!(matches!(
        a.message(mm_client::LocalId(999)),
        Err(ClientError::NotFound)
    ));
}

#[test]
fn a_database_cannot_be_opened_as_another_account_or_with_another_key() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    drop(alice.open(&node));
    let parts = || mm_client::ClientParts {
        node: Box::new(node.link("bob@south")),
        crypto: Box::new(mm_client::testing::TestCrypto::new(
            "bob@south",
            Box::new(clock.clone()),
            Box::new(mm_client::testing::SeededRng::new(1)),
        )),
        clock: Box::new(clock.clone()),
        rng: Box::new(mm_client::testing::SeededRng::new(2)),
        params: mm_client::Params::default(),
    };
    // Alice's key, Bob's address: refused by the account check.
    let key = alice.vault.load("alice@north").unwrap().unwrap();
    alice.vault.store("bob@south", &key).unwrap();
    let err = mm_client::Client::open(&alice.path, "bob@south", alice.vault.as_ref(), parts())
        .unwrap_err();
    assert!(err.to_string().contains("belongs to alice@north"), "{err}");
    // A vault without the key: no new key is made for an old database.
    let other = mm_client::MemoryVault::default();
    let err = mm_client::Client::open(&alice.path, "alice@north", &other, parts()).unwrap_err();
    assert!(err.to_string().contains("missing"), "{err}");
    assert!(other.load("alice@north").unwrap().is_none());
    // A different key: refused by SQLCipher.
    let mut rng = mm_client::testing::SeededRng::new(9);
    other
        .store("alice@north", &mm_client::DbKey::generate(&mut rng))
        .unwrap();
    let err = mm_client::Client::open(&alice.path, "alice@north", &other, parts()).unwrap_err();
    assert!(err.to_string().contains("wrong key"), "{err}");
}
