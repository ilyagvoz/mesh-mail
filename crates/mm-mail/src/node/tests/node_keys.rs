//! This node's NodeKeys, which every local directory record carries
//! (design §9): kept across starts while they serve, signed anew when the
//! release epoch changed or 30 days or less are left, saved in one
//! transaction with the record versions they raise, and renewed while the
//! node runs before they near their end.
//!
//! From the review of #51 (findings 1 and 3), and of #83 (findings 1, 3,
//! 4 and 5).

use mm_core::types::NodeKeys;

use super::*;
use crate::node::store::MailStore;
use crate::node::{DAY_MS, NODE_KEYS, RENEW_RETRY_MS};
use crate::proto::Material;

/// This node's own records (alice's and bob's), in address order.
pub(super) fn own(core: &MailCore) -> Vec<(String, u64, Vec<u8>)> {
    let mut r = core.records();
    r.retain(|(a, _, _)| a.ends_with("@n1"));
    r
}

/// The kept NodeKeys and alice's and bob's record versions, as the store
/// holds them, read without the core (whose reads may renew the keys).
fn kept(f: &Fixture) -> (Vec<u8>, Vec<u64>) {
    let store = MailStore::open(&f.tmp.path().join("n1").join("mail.db")).unwrap();
    let keys = store.meta(NODE_KEYS).unwrap().expect("kept NodeKeys");
    let versions = ["alice", "bob"]
        .map(|l| store.version(&user_keys(l).0).unwrap())
        .to_vec();
    (keys, versions)
}

fn node_keys(bytes: &[u8]) -> NodeKeys {
    let limits = mm_core::params::Limits::default();
    SignedObject::decode(bytes, &limits)
        .unwrap()
        .parse::<NodeKeys>(&limits)
        .unwrap()
        .body
}

/// Moves the core's monotonic clock ahead by `ms`.
pub(super) fn mono_advance(f: &Fixture, ms: u64) {
    f.core()
        .faults
        .mono_ahead_ms
        .fetch_add(ms, Ordering::SeqCst);
}

fn one_up(before: &[u64], after: &[u64]) {
    for (old, new) in before.iter().zip(after) {
        assert_eq!(*new, old + 1, "one version up");
    }
}

/// A failure after the new keys were written and before the versions were
/// raised leaves neither: the old keys stay kept at the old versions, and
/// the next start signs the new keys and raises the versions. Saved apart,
/// the new keys would stay kept with the versions not raised, for good:
/// the next start reuses them and raises nothing.
#[test]
fn a_failure_between_saving_new_keys_and_raising_versions_leaves_neither() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    FAIL_KEY_SAVE.with(|x| x.set(true));
    let err = try_reopen(&f, "release n1 2", 2).unwrap_err();
    assert!(err.contains("injected failure"), "{err}");
    assert_eq!(
        kept(&f),
        (keys.clone(), versions.clone()),
        "neither is left"
    );

    let core = reopen(&f, "release n1 2", 2);
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys);
    assert_eq!(node_keys(&new_keys).epoch, 2);
    one_up(&versions, &new_versions);
    for (_, v, m) in own(&core) {
        assert!(new_versions.contains(&v));
        assert_eq!(Material::decode(&m).unwrap().node_keys, new_keys);
    }
}

/// Kept keys with more than 30 days left are reused at a start; with 30
/// days or less left they are signed anew, one version up.
#[test]
fn a_start_signs_new_keys_once_30_days_or_less_are_left() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    // Signed at the fixture's start for 365 days.
    f.clock.advance(334 * DAY_MS as i64);
    drop(reopen(&f, "release n1", 1));
    assert_eq!(
        kept(&f),
        (keys.clone(), versions.clone()),
        "31 days left: reused"
    );
    f.clock.advance(2 * DAY_MS as i64);
    drop(reopen(&f, "release n1", 1));
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys, "29 days left: signed anew");
    assert!(node_keys(&new_keys).not_after > f.clock.now() + 300 * DAY_MS);
    one_up(&versions, &new_versions);
}

/// Kept keys of another release epoch are signed anew, even with the same
/// release key and a long time left.
#[test]
fn a_start_signs_new_keys_for_a_new_release_epoch() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    drop(reopen(&f, "release n1", 2));
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys);
    assert_eq!(node_keys(&new_keys).epoch, 2);
    assert_eq!(node_keys(&new_keys).release_pk, node_keys(&keys).release_pk);
    one_up(&versions, &new_versions);
}

/// A node left running renews its keys once 30 days or less are left,
/// one version up, and a restart then reuses the renewed keys.
#[test]
fn a_running_node_renews_its_keys_before_their_end() {
    let f = Fixture::new();
    let before = own(f.core());
    let (keys, _) = kept(&f);
    f.clock.advance(334 * DAY_MS as i64);
    assert_eq!(own(f.core()), before, "31 days left: kept");
    f.clock.advance(2 * DAY_MS as i64);
    let renewed = own(f.core());
    let (new_keys, _) = kept(&f);
    assert_ne!(new_keys, keys, "29 days left: renewed");
    assert!(node_keys(&new_keys).not_after > f.clock.now() + 300 * DAY_MS);
    for (old, new) in before.iter().zip(&renewed) {
        assert_eq!(new.1, old.1 + 1, "{}: one version up", new.0);
        assert_eq!(Material::decode(&new.2).unwrap().node_keys, new_keys);
    }
    assert_eq!(own(&reopen(&f, "release n1", 1)), renewed);
}

/// A renewal that fails while the node runs leaves the old keys at the old
/// versions, is not tried again at once (each read of a record would), and
/// goes through once the wait is over.
#[test]
fn a_failed_renewal_leaves_neither_and_waits_before_it_tries_again() {
    let f = Fixture::new();
    let before = own(f.core());
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_SAVE.with(|x| x.set(true));
    assert_eq!(own(f.core()), before, "failed: the old records");
    assert_eq!(
        kept(&f),
        (keys.clone(), versions.clone()),
        "neither is left"
    );
    assert_eq!(own(f.core()), before, "not tried again at once");
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys);
    one_up(&versions, &new_versions);
    for (old, new) in before.iter().zip(&renewed) {
        assert_eq!(new.1, old.1 + 1, "{}: one version up", new.0);
    }
}

/// Keys whose window has not begun (the mesh's clock stepped back past
/// their `not_before`) are renewed while the node runs, as a start would
/// not reuse them.
#[test]
fn a_running_node_renews_keys_whose_window_has_not_begun() {
    let f = Fixture::new();
    let before = own(f.core());
    f.clock.advance(-2 * DAY_MS as i64);
    let renewed = own(f.core());
    let (new_keys, _) = kept(&f);
    assert!(node_keys(&new_keys).not_before <= f.clock.now());
    for (old, new) in before.iter().zip(&renewed) {
        assert_eq!(new.1, old.1 + 1, "{}: one version up", new.0);
    }
}

/// The wait after a failed renewal runs on the monotonic clock: a step
/// back of the mesh's clock neither holds the retry for the step's length
/// nor lets it go early.
#[test]
fn the_retry_wait_ignores_a_step_back_of_the_mesh_clock() {
    let f = Fixture::new();
    let before = own(f.core());
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_SAVE.with(|x| x.set(true));
    assert_eq!(own(f.core()), before, "failed: the old records");
    // The mesh's clock steps back an hour, and moves on past the wait.
    f.clock.advance(-3_600_000);
    f.clock.advance(2 * RENEW_RETRY_MS as i64);
    assert_eq!(own(f.core()), before, "the wait is not over");
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys, "renewed once the wait is over");
    one_up(&versions, &new_versions);
    for (_, v, m) in &renewed {
        assert!(new_versions.contains(v));
        assert_eq!(Material::decode(m).unwrap().node_keys, new_keys);
    }
}

/// A renewal whose commit went through but reported a failure serves the
/// keys the store holds with the versions it raised, and is not repeated:
/// the old keys never go out at the new versions.
#[test]
fn a_commit_reported_failed_that_went_through_serves_the_saved_keys() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys, "the commit went through");
    one_up(&versions, &new_versions);
    for (_, v, m) in &renewed {
        assert!(new_versions.contains(v));
        assert_eq!(
            Material::decode(m).unwrap().node_keys,
            new_keys,
            "version {v} with the saved keys"
        );
    }
    mono_advance(&f, RENEW_RETRY_MS);
    assert_eq!(own(f.core()), renewed, "not renewed again");
    assert_eq!(kept(&f), (new_keys, new_versions));
}

/// A device's sync renews keys near their end, though no record is read.
#[test]
fn a_device_sync_renews_keys_near_their_end() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    pull(&f, &f.alice.kid());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys, "renewed at the sync");
    one_up(&versions, &new_versions);
}

/// A renewal hands every local record, at its new version with the new
/// keys, to one flood (one delta to each neighbour), not one per record.
#[test]
fn a_renewal_floods_the_new_records_in_one_batch() {
    let f = Fixture::new();
    f.clock.advance(336 * DAY_MS as i64);
    super::super::lock(&f.core().faults.flooded).clear();
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    let flooded = std::mem::take(&mut *super::super::lock(&f.core().faults.flooded));
    assert_eq!(flooded.len(), 1, "one batch");
    let mut sent = flooded[0].clone();
    sent.sort_by_key(|r| Material::decode(&r.material).unwrap().address);
    assert_eq!(sent.len(), 2, "alice's and bob's records");
    let n1 = identity("n1", f.mesh).signing.public_key();
    for r in &sent {
        n1.verify(
            &crate::proto::seal_input(&f.mesh, r.version, &r.material),
            &r.seal,
        )
        .expect("each record goes with n1's seal of its new version");
    }
    for ((v, m), (_, rv, rm)) in sent.iter().map(|r| (&r.version, &r.material)).zip(&renewed) {
        assert!(new_versions.contains(v));
        assert_eq!((v, m), (rv, rm), "the records served");
        assert_eq!(Material::decode(m).unwrap().node_keys, new_keys);
    }
}

/// Looks at what the store holds fail until [`reads_work`].
fn reads_fail() {
    FAIL_KEY_REREAD.with(|x| x.set(u32::MAX));
}

fn reads_work() {
    FAIL_KEY_REREAD.with(|x| x.set(0));
}

/// Leaves the node in doubt: a renewal whose commit went through reported
/// a failure, and the store cannot be read back. The keys and versions
/// that landed.
fn in_doubt(f: &Fixture) -> (Vec<u8>, Vec<u64>) {
    let (keys, versions) = kept(f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    reads_fail();
    assert!(own(f.core()).is_empty(), "no local record while in doubt");
    let (landed, raised) = kept(f);
    assert_ne!(landed, keys, "the commit went through");
    one_up(&versions, &raised);
    (landed, raised)
}

/// Every record is served with `keys`, at the version `versions` holds
/// for its account (alice's, then bob's).
fn served_with(records: &[(String, u64, Vec<u8>)], keys: &[u8], versions: &[u64]) {
    assert_eq!(records.len(), 2, "alice's and bob's records");
    for ((a, v, m), want) in records.iter().zip(versions) {
        assert_eq!(v, want, "{a}: the kept version");
        assert_eq!(
            Material::decode(m).unwrap().node_keys,
            keys,
            "{a}: the kept keys"
        );
    }
}

/// A renewal whose commit reported a failure, when the store cannot be
/// read back either, sends no local record while that lasts: never the
/// old keys at a raised version. Once the store can be read, what it holds
/// settles it, with no new write: the landed keys at the raised versions,
/// flooded, and not renewed again.
#[test]
fn keys_in_doubt_are_settled_from_the_store_without_a_write() {
    let f = Fixture::new();
    let (landed, raised) = in_doubt(&f);
    assert!(own(f.core()).is_empty(), "still in doubt");
    reads_work();
    super::super::lock(&f.core().faults.flooded).clear();
    let settled = own(f.core());
    served_with(&settled, &landed, &raised);
    assert_eq!(kept(&f), (landed.clone(), raised.clone()), "no new write");
    let flooded = std::mem::take(&mut *super::super::lock(&f.core().faults.flooded));
    assert_eq!(flooded.len(), 1, "the settled records flooded once");
    assert_eq!(flooded[0].len(), 2);
    mono_advance(&f, RENEW_RETRY_MS);
    assert_eq!(own(f.core()), settled, "not renewed again");
    assert_eq!(kept(&f), (landed, raised));
}

/// In doubt with the new keys landed, a later save that fails too still
/// settles it from what the store holds: the landed keys at the raised
/// versions go out, though they are neither the old keys nor the ones that
/// save tried. From the review of #86 (finding 4).
#[test]
fn keys_in_doubt_are_settled_though_later_saves_keep_failing() {
    let f = Fixture::new();
    let (landed, raised) = in_doubt(&f);
    for _ in 0..2 {
        mono_advance(&f, RENEW_RETRY_MS);
        FAIL_KEY_SAVE.with(|x| x.set(true));
        assert!(own(f.core()).is_empty(), "the store still cannot be read");
    }
    assert_eq!(kept(&f), (landed.clone(), raised.clone()));
    // The look before the save fails, the save fails, the look after it
    // works.
    mono_advance(&f, RENEW_RETRY_MS);
    FAIL_KEY_REREAD.with(|x| x.set(1));
    FAIL_KEY_SAVE.with(|x| x.set(true));
    super::super::lock(&f.core().faults.flooded).clear();
    let settled = own(f.core());
    served_with(&settled, &landed, &raised);
    assert_eq!(kept(&f), (landed, raised), "the failed save left nothing");
    let flooded = std::mem::take(&mut *super::super::lock(&f.core().faults.flooded));
    assert_eq!(flooded.len(), 1, "the settled records flooded once");
    let mut sent = flooded[0].clone();
    sent.sort_by_key(|r| Material::decode(&r.material).unwrap().address);
    let sent: Vec<_> = sent.into_iter().map(|r| (r.version, r.material)).collect();
    let served: Vec<_> = settled.iter().map(|(_, v, m)| (*v, m.clone())).collect();
    assert_eq!(sent, served);
}

/// A version raised by another change while in doubt (a published object,
/// a device enrolled) does not keep the landed keys held back.
#[test]
fn a_version_raised_in_doubt_does_not_hold_the_keys_back() {
    let f = Fixture::new();
    let (landed, raised) = in_doubt(&f);
    let alice = user_keys("alice").0;
    f.core().store().bump_version(&alice).unwrap();
    reads_work();
    served_with(&own(f.core()), &landed, &[raised[0] + 1, raised[1]]);
}

/// New keys the store holds with a version not raised (bob's, kept apart
/// from the bump) never go out: peers already hold other keys at that
/// version. The node stays in doubt until a save goes through.
#[test]
fn kept_keys_at_versions_not_raised_stay_in_doubt() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    SKIP_KEY_BUMP.with(|x| x.set(true));
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    assert!(own(f.core()).is_empty(), "no local record while in doubt");
    let (other, partly) = kept(&f);
    assert_ne!(other, keys);
    assert_eq!(partly, [versions[0] + 1, versions[1]], "bob's not raised");
    assert!(own(f.core()).is_empty(), "still in doubt");
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, other);
    one_up(&partly, &new_versions);
    served_with(&renewed, &new_keys, &new_versions);
}

/// Keys the store holds that this node did not sign never go out, though
/// their versions are raised.
#[test]
fn kept_keys_another_node_signed_stay_in_doubt() {
    let f = Fixture::new();
    let (_, raised) = in_doubt(&f);
    let other = identity("n9", f.mesh);
    let foreign = crate::node::sign_node_keys(&other, 1, f.clock.now()).unwrap();
    MailStore::open(&f.tmp.path().join("n1").join("mail.db"))
        .unwrap()
        .set_meta(NODE_KEYS, &foreign)
        .unwrap();
    reads_work();
    assert!(own(f.core()).is_empty(), "foreign keys are not held");
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, foreign, "a good save settles it");
    one_up(&raised, &new_versions);
    served_with(&renewed, &new_keys, &new_versions);
}

/// A failed save whose transaction was left open (its rollback on drop
/// failed too) is rolled back at the look that follows: the old keys at
/// the old versions go out, and the next renewal is not refused.
#[test]
fn a_transaction_left_open_by_a_failed_save_is_rolled_back() {
    let f = Fixture::new();
    let before = own(f.core());
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    LEAVE_KEY_TX_OPEN.with(|x| x.set(true));
    assert_eq!(own(f.core()), before, "failed: the old records");
    assert_eq!(kept(&f), (keys.clone(), versions.clone()));
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys, "the next save goes through");
    one_up(&versions, &new_versions);
    served_with(&renewed, &new_keys, &new_versions);
}

/// While a transaction left open cannot be rolled back, what it wrote is
/// not committed and never goes out: the node stays in doubt. Once it is
/// rolled back, the old keys at the old versions go out, and the next
/// renewal goes through.
#[test]
fn a_transaction_that_cannot_be_rolled_back_holds_records_back() {
    let f = Fixture::new();
    let before = own(f.core());
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    LEAVE_KEY_TX_OPEN.with(|x| x.set(true));
    FAIL_ROLLBACK.with(|x| x.set(u32::MAX));
    assert!(own(f.core()).is_empty(), "uncommitted keys never go out");
    assert!(own(f.core()).is_empty(), "still open");
    FAIL_ROLLBACK.with(|x| x.set(0));
    assert_eq!(own(f.core()), before, "rolled back: the old records");
    assert_eq!(kept(&f), (keys.clone(), versions.clone()));
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys);
    one_up(&versions, &new_versions);
    served_with(&renewed, &new_keys, &new_versions);
}

/// A version the store holds below one a record may have gone out at
/// (a store put back from a copy, say) never has other keys at that
/// version: the keys stay in doubt, though they are the old ones, and the
/// next save raises the version above the one sent. A transaction left
/// open no longer brings this about: no read sees inside one
/// ([`MailStore`]'s guard), so this lowers the version by hand.
#[test]
fn a_version_held_below_one_sent_is_raised_above_it() {
    let f = Fixture::new();
    let (keys, sent) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_SAVE.with(|x| x.set(true));
    reads_fail();
    assert!(own(f.core()).is_empty(), "the save fails: in doubt");
    assert_eq!(kept(&f), (keys.clone(), sent.clone()), "nothing landed");
    set_version(&f, "alice", sent[0] - 1);
    reads_work();
    assert!(
        own(f.core()).is_empty(),
        "alice's version is below the one sent"
    );
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_ne!(new_keys, keys);
    assert_eq!(new_versions, [sent[0] + 1, sent[1] + 1]);
    served_with(&renewed, &new_keys, &new_versions);
}

/// Sets an account's record version in the store, by a connection of its
/// own.
fn set_version(f: &Fixture, local: &str, version: u64) {
    let db = rusqlite::Connection::open(f.tmp.path().join("n1").join("mail.db")).unwrap();
    db.execute(
        "UPDATE versions SET version = ?2 WHERE mailbox = ?1",
        rusqlite::params![&user_keys(local).0.0[..], version],
    )
    .unwrap();
}

/// Keys in doubt that come to serve again (the mesh's clock stepped back
/// past their start, then forward) are still settled by a renewal once
/// the wait is over, so local records do not stay held back, though the
/// store cannot be read.
#[test]
fn keys_in_doubt_are_settled_though_the_old_keys_serve_again() {
    let f = Fixture::new();
    f.clock.advance(-2 * DAY_MS as i64);
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    reads_fail();
    assert!(own(f.core()).is_empty(), "no local record while in doubt");
    f.clock.advance(2 * DAY_MS as i64);
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    served_with(&renewed, &new_keys, &new_versions);
}

/// Flooded records go in batches whose STATE_DELTA frame is bounded, in
/// order, so a node with many or large records never sends a delta over
/// its link's frame; a record over the bound goes alone.
#[test]
fn floods_are_split_into_bounded_batches() {
    use crate::node::{DELTA_FRAME_OVERHEAD as F, DELTA_RECORD_OVERHEAD as R, flood_batches};
    // Each record counts its 64-byte seal in R.
    let rec = |v: u64, n: usize| crate::proto::DirRecord {
        version: v,
        material: vec![0u8; n],
        seal: [0; 64],
    };
    let sizes = |b: &[Vec<crate::proto::DirRecord>]| -> Vec<Vec<u64>> {
        b.iter()
            .map(|x| x.iter().map(|r| r.version).collect())
            .collect()
    };
    // Room for two 40-byte records.
    let frame = F + 2 * (40 + R);
    // Three 10-byte records fit exactly F + 3 * (10 + R), and no less: the
    // seals count.
    let small = || (1..=3).map(|v| rec(v, 10)).collect::<Vec<_>>();
    let three = F + 3 * (10 + R);
    assert_eq!(sizes(&flood_batches(small(), three)), vec![vec![1, 2, 3]]);
    assert_eq!(
        sizes(&flood_batches(small(), three - 1)),
        vec![vec![1, 2], vec![3]]
    );
    let big = vec![
        rec(1, 40),
        rec(2, 40),
        rec(3, 40),
        rec(4, 150),
        rec(5, 30),
        rec(6, 40),
    ];
    assert_eq!(
        sizes(&flood_batches(big, frame)),
        vec![vec![1, 2], vec![3], vec![4], vec![5, 6]]
    );
    assert!(flood_batches(Vec::new(), frame).is_empty());
}

/// A reader that finds the keys serving (the mesh's clock stepped back)
/// while a renewal saves new keys, and then waits on the store behind it:
/// when that save's commit reports a failure and cannot be read back, the
/// reader sends nothing, never the old keys at the raised version. From
/// the review of #86.
#[test]
fn a_reader_waiting_behind_an_in_doubt_save_sends_nothing() {
    use std::sync::mpsc;
    let alice = user_keys("alice").0;
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    let core = f.core().clone();
    let (committed, on_commit) = mpsc::channel();
    let (go, wait_go) = mpsc::channel::<()>();
    f.clock.advance(336 * DAY_MS as i64);
    let c = core.clone();
    let renewer = std::thread::spawn(move || {
        FAIL_KEY_COMMIT.with(|x| x.set(true));
        FAIL_KEY_REREAD.with(|x| x.set(1));
        // Paused right after the commit, the store still held.
        AFTER_KEY_COMMIT.with(|s| {
            *s.borrow_mut() = Some(Box::new(move || {
                committed.send(()).unwrap();
                wait_go.recv().unwrap();
            }))
        });
        c.renew_node_keys();
    });
    on_commit.recv().unwrap();
    // The mesh's clock steps back: to a reader the old keys serve again.
    f.clock.advance(-(336 * DAY_MS as i64));
    let c = core.clone();
    let reader = std::thread::spawn(move || c.local_material(&alice));
    // Time for the reader to come to the store's lock.
    std::thread::sleep(std::time::Duration::from_millis(50));
    go.send(()).unwrap();
    renewer.join().unwrap();
    let got = reader.join().unwrap();
    let (_, raised) = kept(&f);
    one_up(&versions, &raised);
    if let Ok(Some((v, m))) = &got {
        assert!(
            !(*v == raised[0] && m.node_keys == keys),
            "old keys went out at the raised version {v}"
        );
    }
    assert!(got.is_err(), "nothing goes out while in doubt");
}
