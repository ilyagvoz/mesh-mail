//! This node's NodeKeys, which every local directory record carries
//! (design §9): kept across starts while they serve, signed anew when the
//! release epoch changed or 30 days or less are left, saved in one
//! transaction with the record versions they raise, and renewed while the
//! node runs before they near their end.
//!
//! From the review of #51 (findings 1 and 3).

use mm_core::types::NodeKeys;

use super::*;
use crate::node::store::MailStore;
use crate::node::{DAY_MS, NODE_KEYS};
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
    f.clock.advance(super::super::RENEW_RETRY_MS as i64);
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
