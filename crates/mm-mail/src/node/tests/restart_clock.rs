//! Design v1.4 row 48 at a restart: which stored mail is still live is
//! judged by the node's time, so a node whose clock runs a day ahead
//! judges none of it before its mesh time settles. Mail sealed 29½ days
//! ago has half a day of its 30-day `ttl` left; read a day ahead it looks
//! expired. The start's pass over stored submissions waits for the time
//! to settle, and a Pull before then forgets no mail kept for it. The other
//! way round, mail expired half a day ago looks live a day behind: the
//! pass does not put it back, to be bounced once the time settles.
//! Local mail is filed by the settled time too: a repeat Submit before
//! then is told it is not filed yet.

use std::time::{Duration, Instant};

use mm_node::Held;
use mm_node::item::ItemId;

use super::*;

const DAY_MS: i64 = 86_400_000;
/// How long ago Alice's device sealed the message.
const SENT_AGO_MS: i64 = 29 * DAY_MS + DAY_MS / 2;

/// Alice's Submission of one message to Carol, sealed by her device
/// [`SENT_AGO_MS`] ago: its `ttl` is half a day from now.
fn sealed_long_ago(f: &Fixture) -> Vec<u8> {
    sealed_ago(f, SENT_AGO_MS)
}

/// Alice's Submission of one message to Carol, sealed by her device `ago`
/// ms ago.
fn sealed_ago(f: &Fixture, ago: i64) -> Vec<u8> {
    let carol = f.remote.as_ref().unwrap().carol.clone();
    sealed_to(f, ago, carol)
}

/// Alice's Submission of one message to `to` (address, mailbox and
/// material), sealed by her device `ago` ms ago.
fn sealed_to(f: &Fixture, ago: i64, to: (String, MailboxId, Vec<u8>)) -> Vec<u8> {
    let clock = Arc::new(TestClock::default());
    clock.advance(-ago);
    let then = clock.now();
    let (address, mailbox, material) = to;
    let dir = ClientDirectory::new(f.mesh);
    dir.set_nodes(&[node_entry("n1"), node_entry("n2")]);
    for m in f.core().lookup(&[]).iter().chain([&material]) {
        dir.add(m).unwrap();
    }
    let s = &f.alice.secrets;
    let (cert, _) = s.enrolment(&f.mesh, then);
    let crypto = CoreCrypto::new(s.clone(), cert, dir, Box::new(SharedClock(clock)));
    let composed = Composed {
        from: s.address.clone(),
        to: vec![address.clone()],
        cc: vec![],
        bcc: vec![],
        subject: "sent long ago".into(),
        body: "still on its way".into(),
        in_reply_to: None,
        read_receipt: true,
        certified_read: false,
        created_ms: then,
        attachments: Vec::new(),
    };
    let keys = [DirectoryRecord {
        address,
        mailbox: mm_client::MailboxId(mailbox.0),
        material,
    }];
    crypto
        .seal(&composed, &keys, &mut *f.alice.counter.lock().unwrap())
        .unwrap()
        .remove(0)
        .submission
}

/// Stores the Submission and loses its Envelope, as a crash between the
/// two would: the node never queued it. The stored Envelope. From here on
/// the fixture's core queues nothing: it stands for the process that
/// crashed, though its node's housekeeping still runs (and tells it once
/// that the time settled) beside the restarted one.
fn stored_unqueued(f: &Fixture, submission: &[u8]) -> Vec<u8> {
    let before = f.core().store().submission_envelopes().unwrap();
    f.core().faults.queue.store(u32::MAX, Ordering::SeqCst);
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), submission),
        Err(status::INTERNAL)
    );
    let mut stored = f.core().store().submission_envelopes().unwrap();
    stored.retain(|e| !before.contains(e));
    assert_eq!(stored.len(), 1);
    stored.pop().unwrap()
}

fn eid_of(env: &[u8]) -> Oid {
    SignedObject::decode(env, &mm_core::params::Limits::default())
        .unwrap()
        .oid()
}

fn held(node: &MailNode, env: &[u8]) -> Held {
    node.handle.lookup(&ItemId(eid_of(env).0)).unwrap()
}

/// Stops the fixture's node and starts n1 again over its data, its clock
/// a day ahead and its mesh time not settled: no neighbour answers, and
/// the settle wait is long. The new clock and node.
fn restart_a_day_ahead(f: &Fixture) -> (Arc<TestClock>, MailNode) {
    restart_off_by(f, DAY_MS)
}

/// [`restart_a_day_ahead`], with the clock `off` ms ahead.
fn restart_off_by(f: &Fixture, off: i64) -> (Arc<TestClock>, MailNode) {
    f.node.handle.shutdown();
    let clock = Arc::new(TestClock::default());
    clock.advance(off);
    let node = start_with(
        &f._rt,
        f.mesh,
        "n1",
        &["alice", "bob"],
        &[node_entry("n1"), node_entry("n2")],
        f.tmp.path(),
        clock.clone(),
        NodeParams {
            time_settle_wait: Duration::from_secs(600),
            ..NodeParams::default()
        },
    );
    assert!(!node.time.settled(), "settled with no neighbour to ask");
    (clock, node)
}

/// Mesh time settles a day back, as its first decision would set it.
fn settle(clock: &TestClock, node: &MailNode) {
    settle_by(clock, node, DAY_MS);
}

/// Mesh time settles `off` ms back.
fn settle_by(clock: &TestClock, node: &MailNode, off: i64) {
    clock.advance(-off);
    node.time.set_settle_wait(Duration::ZERO);
    assert!(node.time.settled());
}

/// Whether the node queues `env` within `wait` (housekeeping tells the
/// service the time settled at its next tick).
fn queued_within(node: &MailNode, env: &[u8], wait: Duration) -> bool {
    let end = Instant::now() + wait;
    loop {
        if matches!(held(node, env), Held::Item { .. }) {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn ttl_of(env: &[u8]) -> u64 {
    let limits = mm_core::params::Limits::default();
    SignedObject::decode(env, &limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(&limits)
        .unwrap()
        .body
        .ttl
}

#[test]
fn live_mail_a_day_fast_restart_finds_unqueued_is_queued_once_its_time_settles() {
    let f = Fixture::with_remote();
    let env = stored_unqueued(&f, &sealed_long_ago(&f));
    assert!(matches!(held(&f.node, &env), Held::Unknown));

    let (clock, node) = restart_a_day_ahead(&f);
    // Live by the true time; expired by the node's clock a day ahead.
    let ttl = ttl_of(&env);
    assert!(
        ttl > now_ms() && ttl <= clock.now(),
        "the case is not set up"
    );
    assert!(
        matches!(held(&node, &env), Held::Unknown),
        "queued by a clock a day ahead"
    );

    settle(&clock, &node);
    assert!(
        queued_within(&node, &env, Duration::from_secs(10)),
        "live mail stored before the restart was never queued again: lost"
    );
}

#[test]
fn a_pull_before_a_day_fast_restart_settles_forgets_no_kept_mail() {
    let f = Fixture::with_remote();
    // An Envelope of this node's own with half a day left, and no stored
    // submission behind it: only the kept-mail path can queue it.
    let sealed = sealed_long_ago(&f);
    Fixture::submit(f.core(), &f.alice.kid(), &sealed);
    let stored = f.core().store().submission_envelopes().unwrap();
    let limits = &f.core().limits;
    let sent = SignedObject::decode(&stored[0], limits)
        .unwrap()
        .parse::<mm_core::types::Envelope>(limits)
        .unwrap()
        .body;
    let core = f.core();
    let env = core
        .sign(
            core.tick().unwrap(),
            mm_core::types::Envelope {
                dest: Kid([9; 32]),
                ..sent
            },
        )
        .unwrap()
        .to_bytes();
    let (clock, node) = restart_a_day_ahead(&f);
    // Kept for the next Pull, as a queue that failed in this run keeps it.
    node.core.keep_pending(std::slice::from_ref(&env));

    let body = Value::map([(2, Value::Uint(1 << 20)), (3, Value::Uint(100))]);
    node.core.pull(&f.alice.kid(), &body).unwrap();
    assert_eq!(
        super::super::lock(&node.core.pending_local).len(),
        1,
        "a Pull a day ahead forgot live mail as expired"
    );

    settle(&clock, &node);
    assert!(
        queued_within(&node, &env, Duration::from_secs(10)),
        "kept mail not queued once the time settled"
    );
    node.core.pull(&f.alice.kid(), &body).unwrap();
    assert!(super::super::lock(&node.core.pending_local).is_empty());
}

#[test]
fn expired_mail_a_day_slow_restart_finds_unqueued_is_not_put_back() {
    let f = Fixture::with_remote();
    // Live, with half a day left: the pass that queues it has judged the
    // other too.
    let live = stored_unqueued(&f, &sealed_long_ago(&f));
    // Its ttl passed half a day ago.
    let expired = sealed_ago(&f, 30 * DAY_MS + DAY_MS / 2);
    let env = stored_unqueued(&f, &expired);
    let (clock, node) = restart_off_by(&f, -DAY_MS);
    let ttl = ttl_of(&env);
    assert!(
        ttl <= now_ms() && ttl > clock.now(),
        "the case is not set up"
    );
    assert!(
        matches!(held(&node, &env), Held::Unknown),
        "queued by a clock a day behind"
    );
    // Nor does the device's repeat Submit before the time settles.
    Fixture::submit(&node.core, &f.alice.kid(), &expired);
    assert!(
        matches!(held(&node, &env), Held::Unknown),
        "queued at a repeat Submit by a clock a day behind"
    );

    settle_by(&clock, &node, -DAY_MS);
    assert!(
        queued_within(&node, &live, Duration::from_secs(10)),
        "the owed pass never ran"
    );
    assert!(
        matches!(held(&node, &env), Held::Unknown),
        "expired mail queued again"
    );
}

#[test]
fn local_mail_a_day_fast_restart_finds_unfiled_is_filed_once_its_time_settles() {
    let f = Fixture::with_remote();
    let bob = &f.bob.secrets;
    let material = f
        .core()
        .lookup(std::slice::from_ref(&bob.address))
        .pop()
        .unwrap();
    let submission = sealed_to(
        &f,
        SENT_AGO_MS,
        (bob.address.clone(), bob.mailbox, material),
    );
    let env = stored_unqueued(&f, &submission);
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());
    let (clock, node) = restart_a_day_ahead(&f);

    // The device repeats its Submit before the time settles: the stored
    // receipt is not given with OK for mail nobody filed.
    assert_eq!(
        Fixture::try_submit(&node.core, &f.alice.kid(), &submission),
        Err(status::INTERNAL)
    );
    assert!(f.log(&f.bob.mailbox(), kind::INCOMING).is_empty());

    settle(&clock, &node);
    let end = Instant::now() + Duration::from_secs(10);
    while f.log(&f.bob.mailbox(), kind::INCOMING).is_empty() {
        assert!(
            Instant::now() < end,
            "local mail stored before the restart was never filed: lost"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(f.log(&f.bob.mailbox(), kind::INCOMING).len(), 1);
    assert!(!matches!(held(&node, &env), Held::Unknown));
    assert_eq!(
        Fixture::try_submit(&node.core, &f.alice.kid(), &submission).map(drop),
        Ok(())
    );
}
