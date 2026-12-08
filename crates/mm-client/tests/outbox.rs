//! The outbox when the node refuses: a refusal that may pass waits on its
//! own and holds up nothing else; a final one fails only its own variant;
//! changed keys mean a fresh seal. Also mail to oneself, and Bcc mail sent
//! from another device.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, Fault, ManualClock, Op};
use mm_client::{DeliveryState, Draft, Folder, OutboxState};

fn mesh() -> (FakeNode, ManualClock) {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south", "carol@east"] {
        node.add_user(user);
        node.simulate_devices(user);
    }
    (node, ManualClock::new(T0))
}

#[test]
fn a_refused_submission_waits_alone_and_incoming_mail_still_arrives() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    b.send(&draft("alice@north", "from bob", "hello")).unwrap();
    settle(&mut b);

    // Status 15 (internal error) on Alice's first submit.
    node.inject(Op::Submit, Fault::Refuse { code: 15 });
    let id = a.send(&draft("bob@south", "to bob", "hi")).unwrap();
    let report = a.sync_now().unwrap();
    assert!(report.error.is_none(), "{report:?}");
    assert_eq!(report.submitted, 0);
    assert_eq!(a.list(Folder::Inbox).unwrap().len(), 1, "incoming arrived");
    assert_eq!(a.message(id).unwrap().outbox, Some(OutboxState::Sealed));
    assert!(a.connectivity().is_online());

    assert_eq!(a.list(Folder::Outbox).unwrap().len(), 1);

    clock.advance_ms(60 * 60 * 1000);
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.outbox, Some(OutboxState::Submitted));
    assert_eq!(node.times_filed(&sent.msg_id.unwrap(), "bob@south"), 1);
}

#[test]
fn a_final_refusal_of_one_bcc_variant_fails_only_that_recipient() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    // The main variant goes through; the Bcc variant is refused (22).
    node.inject(Op::Submit, Fault::Pass);
    node.inject(Op::Submit, Fault::Refuse { code: 22 });
    let id = a
        .send(&Draft {
            bcc: "carol@east".into(),
            ..draft("bob@south", "plans", "see you")
        })
        .unwrap();
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.folder, Folder::Sent);
    assert_eq!(sent.outbox, Some(OutboxState::Submitted));
    let state = |who: &str| {
        sent.recipients
            .iter()
            .find(|r| r.address == who)
            .map(|r| r.state.clone())
            .unwrap()
    };
    assert!(
        matches!(state("bob@south"), DeliveryState::Delivered(_)),
        "{sent:?}"
    );
    assert!(
        matches!(state("carol@east"), DeliveryState::Failed(ref why) if why.contains("22")),
        "{sent:?}"
    );
}

#[test]
fn changed_keys_mean_a_fresh_seal_and_one_delivery() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    // A first message, so Bob's keys are held and the next seals at once.
    a.send(&draft("bob@south", "first", "hello")).unwrap();
    settle(&mut a);
    node.inject(Op::Submit, Fault::StaleKeys);
    let id = a.send(&draft("bob@south", "keys", "rotated")).unwrap();
    let first = a.message(id).unwrap().msg_id.unwrap();
    settle(&mut a);
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.outbox, Some(OutboxState::Submitted));
    assert_ne!(sent.msg_id.unwrap(), first, "sealed again");
    assert_eq!(node.times_filed(&first, "bob@south"), 0);
    settle(&mut b);
    assert_eq!(b.list(Folder::Inbox).unwrap().len(), 2);
}

#[test]
fn mail_to_oneself_is_in_sent_and_in_the_inbox() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let id = a
        .send(&draft("alice@north", "note to self", "buy milk"))
        .unwrap();
    settle(&mut a);
    settle(&mut a);
    assert_eq!(a.list(Folder::Sent).unwrap().len(), 1);
    let inbox = a.list(Folder::Inbox).unwrap();
    assert_eq!(inbox.len(), 1);
    let got = a.message(inbox[0].id).unwrap();
    assert_eq!(got.body, "buy milk");
    assert_eq!(a.search("milk").unwrap().len(), 2);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.msg_id, got.msg_id);
    assert!(
        matches!(sent.recipients[0].state, DeliveryState::Delivered(_)),
        "{sent:?}"
    );
}

#[test]
fn bcc_mail_from_another_device_is_one_sent_message_with_receipts() {
    let (node, clock) = mesh();
    let laptop = Device::new("alice@north", &clock);
    let desktop = Device::new("alice@north", &clock);
    let mut l = laptop.open(&node);
    l.send(&Draft {
        bcc: "carol@east".into(),
        ..draft("bob@south", "from the laptop", "hi both")
    })
    .unwrap();
    settle(&mut l);
    let mut d = desktop.open(&node);
    settle(&mut d);
    let sent = d.list(Folder::Sent).unwrap();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let detail = d.message(sent[0].id).unwrap();
    let mut who: Vec<&str> = detail
        .recipients
        .iter()
        .map(|r| r.address.as_str())
        .collect();
    who.sort_unstable();
    assert_eq!(who, ["bob@south", "carol@east"]);
    assert!(
        detail
            .recipients
            .iter()
            .all(|r| matches!(r.state, DeliveryState::Delivered(_))),
        "{detail:?}"
    );
}

/// Status 9 on one variant of a Bcc message: neither recipient loses it,
/// and neither gets it twice.
fn stale_keys_on_a_bcc_message(fault_on_second_submit: bool) {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let bob = Device::new("bob@south", &clock);
    let carol = Device::new("carol@east", &clock);
    let mut a = alice.open(&node);
    let bcc = |subject: &str| Draft {
        bcc: "carol@east".into(),
        ..draft("bob@south", subject, "x")
    };
    // Keys held first, so the next message seals at once.
    a.send(&bcc("first")).unwrap();
    settle(&mut a);
    if fault_on_second_submit {
        node.inject(Op::Submit, Fault::Pass);
    }
    node.inject(Op::Submit, Fault::StaleKeys);
    let id = a.send(&bcc("second")).unwrap();
    for _ in 0..5 {
        a.sync_now().unwrap();
        clock.advance_ms(3_600_000);
    }
    let sent = a.message(id).unwrap();
    assert_eq!(sent.outbox, Some(OutboxState::Submitted), "{sent:?}");
    let (mut b, mut c) = (bob.open(&node), carol.open(&node));
    settle(&mut b);
    settle(&mut c);
    let got = |c: &mm_client::Client| {
        c.list(Folder::Inbox)
            .unwrap()
            .iter()
            .filter(|m| m.subject == "second")
            .count()
    };
    assert_eq!((got(&b), got(&c)), (1, 1));
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert!(
        sent.recipients
            .iter()
            .all(|r| matches!(r.state, DeliveryState::Delivered(_))),
        "{sent:?}"
    );
}

#[test]
fn stale_keys_on_the_visible_variant_of_a_bcc_message() {
    stale_keys_on_a_bcc_message(false);
}

#[test]
fn stale_keys_on_the_bcc_variant_after_the_visible_one_went_out() {
    stale_keys_on_a_bcc_message(true);
}

/// Sends To bob, Bcc carol and dave through a list of Submit faults and
/// counts how many copies each recipient got.
fn bcc_run(faults: &[Fault]) -> (usize, usize, usize, String) {
    let node = FakeNode::new();
    for u in ["alice@north", "bob@south", "carol@east", "dave@west"] {
        node.add_user(u);
        node.simulate_devices(u);
    }
    let clock = ManualClock::new(T0);
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let message = |subject: &str| Draft {
        bcc: "carol@east, dave@west".into(),
        ..draft("bob@south", subject, "x")
    };
    // Keys held first, so the next message seals at once.
    a.send(&message("warm")).unwrap();
    settle(&mut a);
    for f in faults {
        node.inject(Op::Submit, *f);
    }
    let id = a.send(&message("probe")).unwrap();
    for _ in 0..12 {
        let _ = a.sync_now();
        clock.advance_ms(3_600_000);
    }
    let sent = a.message(id).unwrap();
    let detail = format!("{:?} {:?}", sent.outbox, sent.recipients);
    let copies = |who: &str| {
        let device = Device::new(who, &clock);
        let mut c = device.open(&node);
        settle(&mut c);
        c.list(Folder::Inbox)
            .unwrap()
            .iter()
            .filter(|m| m.subject == "probe")
            .count()
    };
    (
        copies("bob@south"),
        copies("carol@east"),
        copies("dave@west"),
        detail,
    )
}

/// From the Tester's probes: status 9 mixed with lost replies, "already
/// held" (12), busy and other refusals. Each recipient gets the message
/// once (bob none when the server refuses his copy for good).
#[test]
fn stale_keys_in_any_fault_mix_deliver_each_recipient_once() {
    use Fault::*;
    let cases: Vec<(&str, Vec<Fault>)> = vec![
        ("9 on visible", vec![StaleKeys]),
        ("9 on first bcc", vec![Pass, StaleKeys]),
        ("9 on last bcc", vec![Pass, Pass, StaleKeys]),
        ("9 twice", vec![StaleKeys, StaleKeys]),
        ("9 then lost reply", vec![StaleKeys, LoseReply]),
        (
            "lost reply, resend ok, 9 on a bcc",
            vec![LoseReply, Pass, StaleKeys],
        ),
        (
            "bcc lost reply, then 9 on the next bcc",
            vec![Pass, LoseReply, Pass, StaleKeys],
        ),
        (
            "bcc lost reply, resend answered 12, 9 on the next bcc",
            vec![Pass, LoseReply, Refuse { code: 12 }, StaleKeys],
        ),
        (
            "bcc lost reply, resend answered 15, 9 on the next bcc",
            vec![Pass, LoseReply, Refuse { code: 15 }, StaleKeys],
        ),
        ("busy then 9", vec![Busy { retry_after_ms: 10 }, StaleKeys]),
        ("15 then 9", vec![Refuse { code: 15 }, StaleKeys]),
        (
            "22 on visible, then 9 on a bcc",
            vec![Refuse { code: 22 }, StaleKeys],
        ),
    ];
    let mut off = Vec::new();
    for (name, faults) in cases {
        let (b, c, d, detail) = bcc_run(&faults);
        let want_bob = usize::from(!name.starts_with("22"));
        if (b, c, d) != (want_bob, 1, 1) {
            off.push(format!("{name}: bob {b}, carol {c}, dave {d} ({detail})"));
        }
    }
    assert!(off.is_empty(), "{off:#?}");
}
