//! Files and long bodies (design §11.6): they travel as chunks, the upload
//! and the fetch resume where a cut left them, and mail that cannot leave
//! says why.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, Fault, ManualClock, Op, TEST_CHUNK_SIZE};
use mm_client::{
    Attachment, AttachmentState, ClientError, DeliveryState, Draft, Folder, OutboxState,
};

fn mesh() -> (FakeNode, ManualClock) {
    let node = FakeNode::new();
    for user in ["alice@north", "bob@south"] {
        node.add_user(user);
    }
    (node, ManualClock::new(T0))
}

fn noise(len: usize, mut x: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn long_text(len: usize) -> String {
    let mut s = String::new();
    let mut i = 0u32;
    while s.len() < len {
        s.push_str(&format!(
            "line {i} of a long report on the harbour relay.\n"
        ));
        i += 1;
    }
    s
}

fn with_file(to: &str, body: &str, data: Vec<u8>) -> Draft {
    Draft {
        attachments: vec![Attachment {
            name: "survey.bin".into(),
            mime: "application/octet-stream".into(),
            data,
        }],
        ..draft(to, "the survey", body)
    }
}

/// Chunks and 4 KiB pieces of `len` bytes, as the fake node cuts them.
fn chunks_of(len: usize) -> u32 {
    len.div_ceil(TEST_CHUNK_SIZE) as u32
}

fn pieces_of(len: usize) -> u32 {
    let full = (len / TEST_CHUNK_SIZE) as u32 * (TEST_CHUNK_SIZE / 4096) as u32;
    full + (len % TEST_CHUNK_SIZE).div_ceil(4096) as u32
}

#[test]
fn a_file_and_a_long_body_reach_the_reader() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = long_text(20_000);
    let file = noise(100_000, 7);
    let id = a
        .send(&with_file("bob@south", &body, file.clone()))
        .unwrap();
    settle(&mut a);
    assert_eq!(a.message(id).unwrap().outbox, Some(OutboxState::Submitted));

    settle(&mut b);
    let row = &b.list(Folder::Inbox).unwrap()[0];
    assert_eq!(row.attachments, 1, "the long body is not counted as a file");
    let got = b.open_message(row.id).unwrap();
    assert!(!got.body_pending);
    assert_eq!(got.body, body);
    assert_eq!(got.attachments.len(), 1);
    let summary = &got.attachments[0];
    assert_eq!(
        (summary.name.as_str(), summary.size, &summary.state),
        ("survey.bin", 100_000, &AttachmentState::Ready)
    );
    assert_eq!(b.attachment(row.id, 0).unwrap().data, file);
    // The body is searchable once it is here.
    assert_eq!(b.search("harbour relay").unwrap().len(), 1);

    // The sender's own copy keeps the file, with nothing to fetch.
    let sent = a.message(id).unwrap();
    assert_eq!(sent.attachments[0].state, AttachmentState::Ready);
    assert_eq!(a.attachment(id, 0).unwrap().data, file);
    // Only Bob fetched: for the body and the file, a chunk list and one
    // batch of chunks each.
    assert_eq!(node.calls(Op::GetChunks), 4);
}

#[test]
fn an_upload_cut_midway_resumes_where_it_stopped() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let file = noise(100_000, 8);
    node.cut_after_chunks(3);
    let id = a
        .send(&with_file("bob@south", "see the file", file))
        .unwrap();
    let report = a.sync_now().unwrap();
    assert!(report.error.is_some(), "the link dropped: {report:?}");
    let held = a.message(id).unwrap();
    assert_eq!(held.outbox, Some(OutboxState::Sealed));
    // A dropped link is not a problem with the message.
    assert_eq!(held.problem, None);
    assert_eq!(held.recipients[0].state, DeliveryState::Waiting);

    settle(&mut a);
    assert_eq!(a.message(id).unwrap().outbox, Some(OutboxState::Submitted));
    assert_eq!(
        node.chunks_taken(),
        chunks_of(100_000),
        "no chunk was sent twice"
    );
}

#[test]
fn a_fetch_cut_midway_resumes_where_it_stopped() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let file = noise(100_000, 9);
    a.send(&with_file("bob@south", "see the file", file.clone()))
        .unwrap();
    settle(&mut a);

    // 10 pieces, then the link drops: two chunks and a half are here.
    node.cut_after_pieces(10);
    let report = b.sync_now().unwrap();
    assert!(report.error.is_some(), "the link dropped: {report:?}");
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let partial = b.message(id).unwrap();
    assert_eq!(
        partial.attachments[0].state,
        AttachmentState::Fetching {
            chunks_held: 2,
            chunks: u64::from(chunks_of(100_000)),
        }
    );
    assert!(
        b.attachment(id, 0).is_err(),
        "a file is not shown until whole"
    );

    // Dropped and opened again, as after a restart: it carries on.
    drop(b);
    let mut b = bob.open(&node);
    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, file);
    assert_eq!(
        node.pieces_served(),
        pieces_of(100_000),
        "no piece was fetched twice"
    );
}

/// The chunk list comes from the server, not the sender: one that does
/// not make the signed root keeps nothing, and the file is fetched once a
/// good list comes.
#[test]
fn a_chunk_list_that_does_not_match_the_signed_root_is_not_kept() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let file = noise(40_000, 10);
    a.send(&with_file("bob@south", "see the file", file.clone()))
        .unwrap();
    settle(&mut a);
    node.tamper_next_manifest();
    b.sync_now().unwrap();
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let got = b.message(id).unwrap();
    assert!(
        matches!(
            got.attachments[0].state,
            AttachmentState::Fetching { chunks_held: 0, .. }
        ),
        "{:?}",
        got.attachments
    );
    assert!(
        got.attachments[0]
            .note
            .as_deref()
            .is_some_and(|n| n.contains("signed"))
    );
    assert_eq!(node.pieces_served(), 0, "no chunk fetched on a bad list");
    assert!(b.attachment(id, 0).is_err());

    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, file);
}

/// Chunking the sender signed but that no node would take (here a size
/// that is not a power of two) fails the file at once: it is
/// not fetched again and again.
#[test]
fn a_file_cut_into_odd_chunks_fails_at_once() {
    let (node, clock) = mesh();
    let mut alice = Device::new("alice@north", &clock);
    alice.chunk_size = 5000;
    let bob = Device::new("bob@south", &clock);
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    a.send(&with_file("bob@south", "see the file", noise(10_000, 12)))
        .unwrap();
    settle(&mut a);
    settle(&mut b);
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let got = b.message(id).unwrap();
    assert!(
        matches!(&got.attachments[0].state, AttachmentState::Failed(_)),
        "{:?}",
        got.attachments
    );
    assert_eq!(node.pieces_served(), 0);
}

/// A long body that can never be fetched keeps its message shut for good:
/// it is not shown half there, and opening it sends no read receipt.
#[test]
fn a_long_body_that_cannot_be_fetched_keeps_its_message_shut() {
    let (node, clock) = mesh();
    let mut alice = Device::new("alice@north", &clock);
    alice.chunk_size = 5000;
    let bob = Device::new("bob@south", &clock);
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    a.send(&Draft {
        read_receipt: true,
        ..draft("bob@south", "long", &long_text(20_000))
    })
    .unwrap();
    settle(&mut a);
    settle(&mut b);
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let got = b.open_message(id).unwrap();
    assert!(
        got.locked_reason
            .as_deref()
            .is_some_and(|r| r.contains("cannot be fetched")),
        "{got:?}"
    );
    assert!(got.body.is_empty());
    assert!(!got.read_receipt_sent);
    assert!(!b.list(Folder::Inbox).unwrap()[0].seen);
}

/// A server that keeps sending bytes that do not check does not hold the
/// sync up: the pass ends with a note, and a later one fetches the file.
#[test]
fn chunks_that_do_not_check_end_the_pass_and_are_fetched_again() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let file = noise(40_000, 11);
    a.send(&with_file("bob@south", "see the file", file.clone()))
        .unwrap();
    settle(&mut a);
    node.corrupt_pieces(true);
    let report = b.sync_now().unwrap();
    assert!(report.error.is_none(), "{report:?}");
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let got = b.message(id).unwrap();
    assert!(
        matches!(
            got.attachments[0].state,
            AttachmentState::Fetching { chunks_held: 0, .. }
        ),
        "{:?}",
        got.attachments
    );
    assert!(got.attachments[0].note.is_some());
    node.corrupt_pieces(false);
    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, file);
}

#[test]
fn a_long_body_shows_once_it_is_fetched() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = long_text(20_000);
    a.send(&Draft {
        read_receipt: true,
        ..draft("bob@south", "long", &body)
    })
    .unwrap();
    settle(&mut a);

    // Its first piece, then the link drops.
    node.cut_after_pieces(1);
    let _ = b.sync_now().unwrap();
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let waiting = b.message(id).unwrap();
    assert!(waiting.body_pending);
    assert!(waiting.body.is_empty());
    // Shut until its text is here: opening it marks nothing as read.
    assert!(waiting.locked_reason.is_some());
    let opened = b.open_message(id).unwrap();
    assert!(!opened.read_receipt_sent);
    assert!(!b.list(Folder::Inbox).unwrap()[0].seen);
    assert!(waiting.attachments.is_empty(), "the body is not a file");

    settle(&mut b);
    let got = b.message(id).unwrap();
    assert!(!got.body_pending);
    assert_eq!(got.body, body);
}

#[test]
fn a_refused_upload_shows_why_and_passes_later() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    node.inject(Op::PutBlob, Fault::Refuse { code: 15 });
    let id = a
        .send(&with_file("bob@south", "see the file", noise(40_000, 3)))
        .unwrap();
    let report = a.sync_now().unwrap();
    assert!(report.error.is_none(), "{report:?}");

    let held = a.message(id).unwrap();
    let why = held.problem.clone().expect("the reason is shown");
    assert!(why.contains("15"), "{why}");
    assert!(
        matches!(&held.recipients[0].state, DeliveryState::Held(w) if *w == why),
        "{:?}",
        held.recipients
    );
    assert!(
        held.recipients[0]
            .state
            .to_string()
            .starts_with("not sent yet: ")
    );
    let row = &a.list(Folder::Outbox).unwrap()[0];
    assert!(matches!(row.delivery, Some(DeliveryState::Held(_))));

    clock.advance_ms(60 * 60 * 1000);
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.outbox, Some(OutboxState::Submitted));
    assert_eq!(sent.problem, None);
}

/// Status 13 on an upload: the mailbox's files not sent yet fill the
/// server's quota for them (design §11.6 item 8). That passes as other
/// mail goes out or the server collects what was left unsent, so the
/// message waits and goes later, where a 13 on the Submit fails it.
#[test]
fn an_upload_over_the_servers_quota_waits_and_passes_later() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    node.inject(Op::PutBlob, Fault::Refuse { code: 13 });
    let id = a
        .send(&with_file("bob@south", "see the file", noise(40_000, 3)))
        .unwrap();
    let report = a.sync_now().unwrap();
    assert!(report.error.is_none(), "{report:?}");
    let held = a.message(id).unwrap();
    assert_eq!(held.outbox, Some(OutboxState::Sealed), "not failed");
    let why = held.problem.clone().expect("the reason is shown");
    assert!(why.contains("full"), "{why}");

    clock.advance_ms(60 * 60 * 1000);
    settle(&mut a);
    let sent = a.message(id).unwrap();
    assert_eq!(sent.outbox, Some(OutboxState::Submitted));
    assert_eq!(sent.problem, None);
}

#[test]
fn drafts_keep_their_files() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let draft = with_file("bob@south", "later", noise(5_000, 4));
    let saved = a.save_draft(&draft).unwrap();
    drop(a);
    let a = alice.open(&node);
    let back = a.drafts().unwrap();
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].id, Some(saved));
    assert_eq!(back[0].attachments, draft.attachments);
}

#[test]
fn too_many_files_or_a_nameless_one_is_refused_at_send() {
    let (node, clock) = mesh();
    let alice = Device::new("alice@north", &clock);
    let mut a = alice.open(&node);
    let one = Attachment {
        name: "a.txt".into(),
        mime: "text/plain".into(),
        data: b"a".to_vec(),
    };
    let many = Draft {
        attachments: vec![one.clone(); 128],
        ..draft("bob@south", "many", "")
    };
    assert!(matches!(a.send(&many), Err(ClientError::Invalid(_))));
    let nameless = Draft {
        attachments: vec![Attachment {
            name: "  ".into(),
            ..one
        }],
        ..draft("bob@south", "nameless", "")
    };
    assert!(matches!(a.send(&nameless), Err(ClientError::Invalid(_))));
    assert!(a.list(Folder::Outbox).unwrap().is_empty());
}
