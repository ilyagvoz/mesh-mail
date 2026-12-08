//! An item the node has filed, whose content the mail service then fails
//! to file (a full disk between the two writes, say), is not lost: the node
//! keeps what is owed for it and housekeeping hands it over again. Nobody
//! re-sends it, since the node has taken it: for an Envelope its origin
//! waits out the e2e timeout, and a ReceiptEnvelope is never re-sent.
//!
//! Alice, on n1, writes to Carol, on n2. The two nodes never meet, so
//! each test carries the items across by hand: n2 files the Envelope, and
//! n1 files the ReceiptEnvelope n2 sends back.

use std::time::{Duration, Instant};

use super::*;

/// Housekeeping leaves a filing younger than ten ticks alone (a second
/// each with the default parameters); the clock is moved past that.
const PAST_TEN_TICKS_MS: i64 = 60_000;

fn n2(f: &Fixture) -> &MailNode {
    &f.remote.as_ref().expect("a fixture with n2")._node
}

/// Alice's message to Carol, sent on n1: the Envelope n1 queues for n2,
/// which n2 can seal its acceptance back to (it holds n1's release key).
fn alice_to_carol(f: &Fixture) -> Vec<u8> {
    let (_, submission) = f.seal_to_carol();
    Fixture::submit(f.core(), &f.alice.kid(), &submission);
    let mut envelopes = f.core().store().submission_envelopes().unwrap();
    assert_eq!(envelopes.len(), 1);
    let n1_record = f.core().lookup(&[]).pop().expect("n1 publishes records");
    n2(f).core.absorb(&[sealed("n1", f.mesh, 1, n1_record)]);
    envelopes.pop().unwrap()
}

/// How many incoming mails Carol's log on n2 holds.
fn carols_mail(f: &Fixture) -> usize {
    let carol = f.remote.as_ref().unwrap().carol.1;
    let (rows, _) = n2(f)
        .core
        .store()
        .entries(&carol, 0, 10_000, u32::MAX)
        .unwrap();
    rows.iter().filter(|r| r.1 == kind::INCOMING).count()
}

/// Polls `done` until it holds; fails with `what` after ten seconds.
fn wait_for(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The Envelope side: n2 has filed Alice's Envelope for Carol, and the
/// mail service's filing fails once. Carol's mail and its acceptance are
/// still owed, and the next housekeeping files the mail and queues the
/// acceptance for n1, with no re-send from n1.
#[test]
fn an_envelope_whose_filing_failed_is_filed_by_housekeeping() {
    let f = Fixture::with_remote();
    let env = alice_to_carol(&f);
    let n2 = n2(&f);
    n2.core.faults.file_envelope.store(1, Ordering::SeqCst);
    n2.handle.submit_local(&env).unwrap();
    assert_eq!(carols_mail(&f), 0, "the injected failure filed nothing");
    assert!(
        n2.handle.held_receipts().unwrap().is_empty(),
        "no acceptance yet"
    );

    f.clock.advance(PAST_TEN_TICKS_MS);
    wait_for("housekeeping never filed the Envelope again", || {
        carols_mail(&f) == 1
    });
    wait_for("the acceptance for n1 was never queued", || {
        n2.handle.held_receipts().unwrap().len() == 1
    });
}

/// The receipt side: n1, the message's origin, has filed n2's
/// ReceiptEnvelope (the acceptance has ended n1's copy, so n2 never sends
/// it again), and filing its statements in Alice's log fails once. The next
/// housekeeping files them.
#[test]
fn receipts_whose_filing_failed_are_filed_by_housekeeping() {
    let f = Fixture::with_remote();
    let env = alice_to_carol(&f);
    let n2 = n2(&f);
    n2.handle.submit_local(&env).unwrap();
    let receipts = n2.handle.held_receipts().unwrap();
    assert_eq!(receipts.len(), 1, "n2 queued its acceptance for n1");

    f.core().faults.receipt_entries.store(1, Ordering::SeqCst);
    f.node.handle.submit_local(&receipts[0]).unwrap();
    assert_eq!(
        f.statements(ObjectType::AcceptReceipt),
        0,
        "the injected failure filed nothing"
    );

    f.clock.advance(PAST_TEN_TICKS_MS);
    wait_for("housekeeping never filed the receipts again", || {
        f.statements(ObjectType::AcceptReceipt) == 1
    });
}

/// A filing that fails again when housekeeping retries it waits another
/// ten ticks, rather than being tried on every tick: one that can never
/// succeed (an origin whose release key never arrives, say) costs one try
/// per ten ticks.
#[test]
fn a_filing_that_fails_again_waits_ten_ticks() {
    let f = Fixture::with_remote();
    let env = alice_to_carol(&f);
    let n2 = n2(&f);
    // The node's own filing and housekeeping's first retry fail.
    n2.core.faults.file_envelope.store(2, Ordering::SeqCst);
    n2.handle.submit_local(&env).unwrap();
    f.clock.advance(PAST_TEN_TICKS_MS);
    wait_for("housekeeping never tried the Envelope again", || {
        n2.core.faults.file_envelope.load(Ordering::SeqCst) == 0
    });
    // At least one more tick (a second) with the clock held: no retry yet.
    std::thread::sleep(Duration::from_millis(1_500));
    assert_eq!(carols_mail(&f), 0, "retried within ten ticks of a failure");

    f.clock.advance(PAST_TEN_TICKS_MS);
    wait_for("housekeeping never filed the Envelope again", || {
        carols_mail(&f) == 1
    });
}
