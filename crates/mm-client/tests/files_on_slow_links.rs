//! Files on slow links (design §14.1): on a constrained link a long body
//! and small files come with their mail, and larger files wait until the
//! user asks for them, their size shown first; on a severe link every file
//! waits. An ask is kept on the device, so it resumes over cuts and
//! restarts; on a fast link every file comes as before.

use crate::common;

use common::{Device, T0, draft, settle};
use mm_client::testing::{FakeNode, ManualClock, Op, TEST_CHUNK_SIZE};
use mm_client::{Attachment, AttachmentState, Client, Draft, Folder, LinkSpeed, LocalId};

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

/// A body too long to travel inline: it goes as a long body (§11.6 item
/// 7), which the client always fetches at once. Noise in hex, so the
/// sender's compression cannot bring it back under the inline limit.
fn long_text(len: usize) -> String {
    noise(len / 2, 99)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn file(name: &str, data: Vec<u8>) -> Attachment {
    Attachment {
        name: name.into(),
        mime: "application/octet-stream".into(),
        data,
    }
}

fn with_files(body: &str, files: Vec<Attachment>) -> Draft {
    Draft {
        attachments: files,
        ..draft("bob@south", "the survey", body)
    }
}

/// 4 KiB pieces of a file of `len` bytes, as the fake node serves them.
fn pieces_of(len: usize) -> u32 {
    let full = (len / TEST_CHUNK_SIZE) as u32 * (TEST_CHUNK_SIZE / 4096) as u32;
    full + (len % TEST_CHUNK_SIZE).div_ceil(4096) as u32
}

fn chunks_of(len: usize) -> u64 {
    len.div_ceil(TEST_CHUNK_SIZE) as u64
}

/// Larger than a constrained link fetches unasked (256 KiB).
const LARGE: usize = 300_000;
/// Small enough that a constrained link fetches it unasked.
const SMALL: usize = 20_000;

/// Alice sends Bob a long body, a small file and a large one; Bob syncs
/// until nothing more happens. Returns Bob's id for the message.
fn deliver(node: &FakeNode, a: &mut Client, b: &mut Client, body: &str) -> LocalId {
    a.send(&with_files(
        body,
        vec![
            file("notes.txt", noise(SMALL, 3)),
            file("survey.bin", noise(LARGE, 4)),
        ],
    ))
    .unwrap();
    settle(a);
    let before = node.pieces_served();
    assert_eq!(before, 0, "the sender fetches nothing");
    settle(b);
    b.list(Folder::Inbox).unwrap()[0].id
}

/// The done-when test: on a constrained link the long body comes at once,
/// the large file only once the user asks for it, with its size shown
/// while it waits.
#[test]
fn on_a_constrained_link_a_large_file_waits_for_the_ask_and_the_body_does_not() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = long_text(24_000);
    let id = deliver(&node, &mut a, &mut b, &body);

    // The long body came at once, and so did the small file.
    let got = b.open_message(id).unwrap();
    assert!(!got.body_pending, "the long body is here");
    assert_eq!(got.body, body);
    assert_eq!(got.attachments.len(), 2);
    assert_eq!(got.attachments[0].state, AttachmentState::Ready);
    assert_eq!(b.attachment(id, 0).unwrap().data, noise(SMALL, 3));
    // The large file waits, its size shown, nothing of it fetched.
    let large = &got.attachments[1];
    assert_eq!(
        (large.name.as_str(), large.size, &large.state),
        (
            "survey.bin",
            LARGE as u64,
            &AttachmentState::OnRequest {
                chunks_held: 0,
                chunks: chunks_of(LARGE),
            }
        )
    );
    assert_eq!(
        large.download_bytes,
        chunks_of(LARGE) * TEST_CHUNK_SIZE as u64,
        "the button shows what the fetch takes"
    );
    let err = b.attachment(id, 1).unwrap_err().to_string();
    assert!(err.contains("when you ask"), "{err}");
    let served = node.pieces_served();
    assert!(
        served > pieces_of(SMALL),
        "the body travelled as chunks: {served} pieces"
    );
    let calls = node.calls(Op::GetChunks);

    // More syncs fetch nothing of it.
    clock.advance_ms(60_000);
    settle(&mut b);
    b.sync_now().unwrap();
    assert_eq!(node.pieces_served(), served, "no piece fetched unasked");
    assert_eq!(node.calls(Op::GetChunks), calls, "not even its chunk list");

    // The user asks: it comes with the next sync, every piece once.
    b.request_attachment(id, 1).unwrap();
    assert!(
        matches!(
            b.message(id).unwrap().attachments[1].state,
            AttachmentState::Fetching { chunks_held: 0, .. }
        ),
        "an asked file shows as on its way"
    );
    settle(&mut b);
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 4));
    assert_eq!(
        b.message(id).unwrap().attachments[1].state,
        AttachmentState::Ready
    );
    assert_eq!(node.pieces_served(), served + pieces_of(LARGE));
    // Asking again for a file that is here changes nothing.
    b.request_attachment(id, 1).unwrap();
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 4));
}

/// On a severe link only the long body comes unasked, and each file comes
/// on its own ask, the others still waiting.
#[test]
fn on_a_severe_link_every_file_waits_for_its_own_ask() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Severe);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = long_text(24_000);
    let id = deliver(&node, &mut a, &mut b, &body);

    let got = b.open_message(id).unwrap();
    assert!(!got.body_pending);
    assert_eq!(got.body, body);
    for f in &got.attachments {
        assert!(
            matches!(f.state, AttachmentState::OnRequest { chunks_held: 0, .. }),
            "{f:?}"
        );
    }
    let served = node.pieces_served();

    b.request_attachment(id, 0).unwrap();
    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, noise(SMALL, 3));
    assert_eq!(node.pieces_served(), served + pieces_of(SMALL));
    assert!(matches!(
        b.message(id).unwrap().attachments[1].state,
        AttachmentState::OnRequest { .. }
    ));
}

/// An ask holds over a cut link and a restart: the fetch goes on from the
/// pieces it holds, none fetched twice.
#[test]
fn an_ask_resumes_over_a_cut_and_a_restart() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let id = deliver(&node, &mut a, &mut b, "see the files");
    let served = node.pieces_served();

    b.request_attachment(id, 1).unwrap();
    // 10 pieces, then the link drops: two chunks and a half are here.
    node.cut_after_pieces(10);
    let report = b.sync_now().unwrap();
    assert!(report.error.is_some(), "the link dropped: {report:?}");
    assert_eq!(
        b.message(id).unwrap().attachments[1].state,
        AttachmentState::Fetching {
            chunks_held: 2,
            chunks: chunks_of(LARGE),
        }
    );

    // Opened again, as after a restart, with the link still slow: the ask
    // was kept, and the fetch carries on.
    drop(b);
    let mut b = bob.open(&node);
    settle(&mut b);
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 4));
    assert_eq!(
        node.pieces_served(),
        served + pieces_of(LARGE),
        "no piece was fetched twice"
    );
}

/// Files left waiting on a slow link come on their own once the link is
/// fast again.
#[test]
fn waiting_files_come_once_the_link_is_fast_again() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Severe);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let id = deliver(&node, &mut a, &mut b, "see the files");
    assert!(
        b.message(id)
            .unwrap()
            .attachments
            .iter()
            .all(|f| matches!(f.state, AttachmentState::OnRequest { .. }))
    );
    assert_eq!(node.pieces_served(), 0, "the body was inline");

    node.set_user_link_speed("bob@south", LinkSpeed::Fast);
    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, noise(SMALL, 3));
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 4));
    assert_eq!(node.pieces_served(), pieces_of(SMALL) + pieces_of(LARGE));
}

/// Asking for a file that is not there is refused.
#[test]
fn an_ask_for_no_such_file_is_refused() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Severe);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let id = deliver(&node, &mut a, &mut b, &long_text(24_000));
    let shown: Vec<u32> = b
        .message(id)
        .unwrap()
        .attachments
        .iter()
        .map(|f| f.index)
        .collect();
    assert_eq!(shown.len(), 2);
    assert!(node.pieces_served() > 0, "the body travelled as chunks");
    let body = (0..3).find(|i| !shown.contains(i)).unwrap();
    // The long body is here: asking for it changes nothing.
    b.request_attachment(id, body).unwrap();
    assert!(b.request_attachment(id, 7).is_err());
    assert!(b.request_attachment(LocalId(id.0 + 100), 0).is_err());
}

/// A file the user asked for comes ahead of files nobody asked for
/// (design §14.2), on a fast link too.
#[test]
fn an_asked_file_comes_ahead_of_the_others() {
    let (node, clock) = mesh();
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    a.send(&with_files(
        "see the files",
        vec![
            file("first.bin", noise(LARGE, 5)),
            file("second.bin", noise(LARGE, 6)),
        ],
    ))
    .unwrap();
    settle(&mut a);
    // The mail comes, and the link drops before any piece of a file.
    node.cut_after_pieces(0);
    assert!(b.sync_now().unwrap().error.is_some());
    let id = b.list(Folder::Inbox).unwrap()[0].id;

    b.request_attachment(id, 1).unwrap();
    // One chunk's pieces, then the link drops again.
    node.cut_after_pieces((TEST_CHUNK_SIZE / 4096) as u32);
    assert!(b.sync_now().unwrap().error.is_some());
    let held: Vec<AttachmentState> = b
        .message(id)
        .unwrap()
        .attachments
        .into_iter()
        .map(|f| f.state)
        .collect();
    assert_eq!(
        held,
        [
            AttachmentState::Fetching {
                chunks_held: 0,
                chunks: chunks_of(LARGE),
            },
            AttachmentState::Fetching {
                chunks_held: 1,
                chunks: chunks_of(LARGE),
            },
        ]
    );
    settle(&mut b);
    assert_eq!(b.attachment(id, 0).unwrap().data, noise(LARGE, 5));
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 6));
}

/// A long body over what a slow link fetches unasked waits like a file:
/// the message says so, and the text comes once the user asks.
#[test]
fn a_very_long_body_waits_for_its_ask_on_a_slow_link() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
    let (alice, mut bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    bob.params.eager_body_max_bytes = 8 * 1024;
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let body = long_text(24_000);
    a.send(&draft("bob@south", "the report", &body)).unwrap();
    settle(&mut a);
    settle(&mut b);
    let id = b.list(Folder::Inbox).unwrap()[0].id;
    let d = b.open_message(id).unwrap();
    assert!(d.body_pending);
    let waits = d.body_waits.expect("the body waits");
    assert!(waits.download_bytes > 8 * 1024);
    assert!(
        d.locked_reason
            .as_deref()
            .is_some_and(|r| r.contains("when you ask")),
        "{:?}",
        d.locked_reason
    );
    assert_eq!(node.pieces_served(), 0);

    b.request_attachment(id, waits.index).unwrap();
    settle(&mut b);
    let d = b.open_message(id).unwrap();
    assert_eq!(d.locked_reason, None);
    assert_eq!(d.body_waits, None);
    assert_eq!(d.body, body);
}

/// A file shows that it waits for an ask as soon as its mail is here, even
/// when the link drops before the pass reaches its fetch step.
#[test]
fn a_new_file_shows_it_waits_even_if_the_pass_stops_early() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    // Bob reads a first message that asks for a read receipt: the receipt
    // waits to go with his next sync.
    a.send(&Draft {
        read_receipt: true,
        ..draft("bob@south", "first", "please confirm")
    })
    .unwrap();
    settle(&mut a);
    settle(&mut b);
    let first = b.list(Folder::Inbox).unwrap()[0].id;
    b.open_message(first).unwrap();

    // The next sync brings mail with a large file, then drops while it
    // sends that receipt, before it fetches anything.
    a.send(&with_files(
        "see the file",
        vec![file("survey.bin", noise(LARGE, 4))],
    ))
    .unwrap();
    settle(&mut a);
    node.inject(Op::SendReceipt, mm_client::testing::Fault::Unreachable);
    let report = b.sync_now().unwrap();
    assert!(report.error.is_some(), "{report:?}");
    let id = b
        .list(Folder::Inbox)
        .unwrap()
        .into_iter()
        .find(|m| m.id != first)
        .unwrap()
        .id;
    assert!(
        matches!(
            b.message(id).unwrap().attachments[0].state,
            AttachmentState::OnRequest { chunks_held: 0, .. }
        ),
        "{:?}",
        b.message(id).unwrap().attachments
    );
}

/// A file the user asked for comes ahead of a long body that arrives
/// later, so parts a sender adds cannot hold back the ask (design §14.2).
#[test]
fn an_asked_file_comes_ahead_of_new_long_bodies() {
    let (node, clock) = mesh();
    node.set_user_link_speed("bob@south", LinkSpeed::Constrained);
    let (alice, bob) = (
        Device::new("alice@north", &clock),
        Device::new("bob@south", &clock),
    );
    let (mut a, mut b) = (alice.open(&node), bob.open(&node));
    let id = deliver(&node, &mut a, &mut b, "see the files");
    b.request_attachment(id, 1).unwrap();
    a.send(&draft("bob@south", "the report", &long_text(24_000)))
        .unwrap();
    settle(&mut a);
    // One chunk's pieces, then the link drops.
    node.cut_after_pieces((TEST_CHUNK_SIZE / 4096) as u32);
    assert!(b.sync_now().unwrap().error.is_some());
    assert_eq!(
        b.message(id).unwrap().attachments[1].state,
        AttachmentState::Fetching {
            chunks_held: 1,
            chunks: chunks_of(LARGE),
        }
    );
    settle(&mut b);
    assert_eq!(b.attachment(id, 1).unwrap().data, noise(LARGE, 4));
}
