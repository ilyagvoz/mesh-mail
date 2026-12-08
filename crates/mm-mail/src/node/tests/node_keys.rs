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
fn own(core: &MailCore) -> Vec<(String, u64, Vec<u8>)> {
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
fn mono_advance(f: &Fixture, ms: u64) {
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
    sent.sort_by_key(|(_, m)| Material::decode(m).unwrap().address);
    assert_eq!(sent.len(), 2, "alice's and bob's records");
    for ((v, m), (_, rv, rm)) in sent.iter().zip(&renewed) {
        assert!(new_versions.contains(v));
        assert_eq!((v, m), (rv, rm), "the records served");
        assert_eq!(Material::decode(m).unwrap().node_keys, new_keys);
    }
}

/// A renewal whose commit reported a failure, when the store cannot be
/// read back either, sends no local record until a later renewal settles
/// what is kept: never the old keys at a raised version.
#[test]
fn keys_in_doubt_after_a_failed_commit_are_not_served() {
    let f = Fixture::new();
    let (keys, versions) = kept(&f);
    f.clock.advance(336 * DAY_MS as i64);
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    FAIL_KEY_REREAD.with(|x| x.set(true));
    assert!(own(f.core()).is_empty(), "no local record while in doubt");
    let (landed, raised) = kept(&f);
    assert_ne!(landed, keys, "the commit went through");
    one_up(&versions, &raised);
    assert!(own(f.core()).is_empty(), "still in doubt during the wait");
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    one_up(&raised, &new_versions);
    assert_eq!(renewed.len(), 2);
    for (_, v, m) in &renewed {
        assert!(new_versions.contains(v));
        assert_eq!(Material::decode(m).unwrap().node_keys, new_keys);
    }
}

/// Keys in doubt that come to serve again (the mesh's clock stepped back
/// past their start, then forward) are still settled by a renewal once
/// the wait is over, so local records do not stay held back.
#[test]
fn keys_in_doubt_are_settled_though_the_old_keys_serve_again() {
    let f = Fixture::new();
    f.clock.advance(-2 * DAY_MS as i64);
    FAIL_KEY_COMMIT.with(|x| x.set(true));
    FAIL_KEY_REREAD.with(|x| x.set(true));
    assert!(own(f.core()).is_empty(), "no local record while in doubt");
    f.clock.advance(2 * DAY_MS as i64);
    mono_advance(&f, RENEW_RETRY_MS);
    let renewed = own(f.core());
    let (new_keys, new_versions) = kept(&f);
    assert_eq!(renewed.len(), 2, "settled");
    for (_, v, m) in &renewed {
        assert!(new_versions.contains(v));
        assert_eq!(Material::decode(m).unwrap().node_keys, new_keys);
    }
}

/// Flooded records go in batches whose STATE_DELTA frame is bounded, in
/// order, so a node with many or large records never sends a delta over
/// its link's frame; a record over the bound goes alone.
#[test]
fn floods_are_split_into_bounded_batches() {
    use crate::node::{DELTA_FRAME_OVERHEAD as F, DELTA_RECORD_OVERHEAD as R, flood_batches};
    let rec = |v: u64, n: usize| (v, vec![0u8; n]);
    let sizes = |b: &[Vec<(u64, Vec<u8>)>]| -> Vec<Vec<u64>> {
        b.iter().map(|x| x.iter().map(|r| r.0).collect()).collect()
    };
    // Room for two 40-byte records.
    let frame = F + 2 * (40 + R);
    let small: Vec<_> = (1..=3).map(|v| rec(v, 10)).collect();
    assert_eq!(sizes(&flood_batches(small, frame)), vec![vec![1, 2, 3]]);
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
        FAIL_KEY_REREAD.with(|x| x.set(true));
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
