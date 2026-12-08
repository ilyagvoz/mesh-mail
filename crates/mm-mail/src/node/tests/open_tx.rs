//! A transaction left open on the mail store (a failed commit whose
//! rollback on drop failed too): no later write joins it, reported saved
//! though it is never committed, and nothing read inside it goes out, so
//! no record version goes out twice with other content.
//!
//! From the review of #90 (findings 1 and 2).

use std::collections::HashMap;

use super::node_keys::{mono_advance, own};
use super::*;
use crate::node::{DAY_MS, RENEW_RETRY_MS};

/// What another connection sees committed of `local`'s account: its
/// UserCert and its record version. In WAL mode a reader is not held up by
/// a transaction left open.
fn committed(f: &Fixture, local: &str) -> (Option<Vec<u8>>, u64) {
    let db = rusqlite::Connection::open(f.tmp.path().join("n1").join("mail.db")).unwrap();
    let mailbox = user_keys(local).0;
    let cert = db
        .query_row(
            "SELECT cert FROM user_certs WHERE mailbox = ?1",
            [&mailbox.0[..]],
            |r| r.get(0),
        )
        .ok();
    let version = db
        .query_row(
            "SELECT version FROM versions WHERE mailbox = ?1",
            [&mailbox.0[..]],
            |r| r.get(0),
        )
        .unwrap_or(0);
    (cert, version)
}

/// Leaves a transaction open on the core's store, as a failed commit
/// whose rollback on drop failed too does. It changed alice's UserCert and
/// raised her version, writes that were reported failed and must never be
/// seen: read, they would go out at a version that comes back with other
/// content once the transaction is rolled back.
fn leave_open(f: &Fixture) {
    leave_open_with(f, true);
}

/// [`leave_open`], with alice's version raised in the transaction or not.
fn leave_open_with(f: &Fixture, bump: bool) {
    let alice = &user_keys("alice").0.0[..];
    let mut store = f.core().store();
    let tx = store.tx().unwrap();
    tx.execute(
        "UPDATE user_certs SET cert = ?2 WHERE mailbox = ?1",
        rusqlite::params![alice, b"a cert never committed".as_slice()],
    )
    .unwrap();
    if bump {
        tx.execute(
            "UPDATE versions SET version = version + 1 WHERE mailbox = ?1",
            [alice],
        )
        .unwrap();
    }
    std::mem::forget(tx);
}

fn rollbacks_fail(n: u32) {
    FAIL_ROLLBACK.with(|x| x.set(n));
}

/// A write after a transaction was left open rolls it back first, and is
/// committed: another connection sees it. Joined to the transaction, it
/// would be reported saved and never be.
#[test]
fn a_write_after_a_transaction_left_open_is_committed() {
    let f = Fixture::new();
    let alice = user_keys("alice").0;
    let (_, version) = committed(&f, "alice");
    leave_open(&f);
    {
        let store = f.core().store();
        store.set_user_cert(&alice, b"a new cert").unwrap();
        assert_eq!(store.bump_version(&alice).unwrap(), version + 1);
    }
    assert_eq!(
        committed(&f, "alice"),
        (Some(b"a new cert".to_vec()), version + 1),
        "both writes committed"
    );
    // And a transaction of the core's own starts, rather than being
    // refused as one inside another.
    leave_open(&f);
    f.core().store().tx().unwrap().commit().unwrap();
    leave_open(&f);
    f.core()
        .store()
        .save_node_keys("a test key", b"kept", &[(alice, 0)])
        .unwrap();
    assert_eq!(committed(&f, "alice").1, version + 2, "the save's bump");
}

/// A renewal of the NodeKeys after a transaction was left open rolls it
/// back and goes through at once, rather than failing as a transaction
/// inside another and waiting out the retry.
#[test]
fn a_key_renewal_after_a_transaction_left_open_goes_through() {
    let f = Fixture::new();
    let before = own(f.core());
    leave_open(&f);
    f.clock.advance(336 * DAY_MS as i64);
    let renewed = own(f.core());
    assert_eq!(renewed.len(), 2);
    for (old, new) in before.iter().zip(&renewed) {
        assert_eq!(new.1, old.1 + 1, "{}: one version up", new.0);
        assert_ne!(new.2, old.2, "{}: the new keys", new.0);
    }
}

/// While a transaction left open cannot be rolled back, every write
/// reports a failure, and nothing read inside it goes out. Once it is
/// rolled back, writes are committed again.
#[test]
fn a_write_while_the_transaction_cannot_be_rolled_back_fails() {
    let f = Fixture::new();
    let alice = user_keys("alice").0;
    let before = committed(&f, "alice");
    leave_open(&f);
    rollbacks_fail(u32::MAX);
    {
        let mut store = f.core().store();
        store.set_user_cert(&alice, b"a new cert").unwrap_err();
        store.bump_version(&alice).unwrap_err();
        store.tx().unwrap_err();
        store.devices_of(&alice).unwrap_err();
        store.remotes().unwrap_err();
    }
    assert!(own(f.core()).is_empty(), "nothing read inside it goes out");
    assert_eq!(committed(&f, "alice"), before, "nothing reported saved");
    rollbacks_fail(0);
    {
        let store = f.core().store();
        store.set_user_cert(&alice, b"a new cert").unwrap();
        store.bump_version(&alice).unwrap();
    }
    assert_eq!(
        committed(&f, "alice"),
        (Some(b"a new cert".to_vec()), before.1 + 1)
    );
    assert_eq!(own(f.core())[0].1, before.1 + 1, "served once committed");
}

/// Every record alice's account served, by version: one material each.
#[derive(Default)]
struct Served(HashMap<u64, Vec<u8>>);

impl Served {
    /// Reads this node's records, and fails if alice's went out at a
    /// version already served with other content, which peers that took
    /// the first copy would never replace.
    fn look(&mut self, f: &Fixture, step: &str) {
        for (address, version, material) in own(f.core()) {
            if !address.starts_with("alice@") {
                continue;
            }
            let first = self.0.entry(version).or_insert_with(|| material.clone());
            assert!(
                *first == material,
                "{step}: alice's record went out at v{version} again with other content"
            );
        }
    }
}

/// The case of the review of #90: a cert change and its version bump made
/// after another path left a transaction open (that changed alice's cert,
/// and raised her version or not), then a renewal of the
/// NodeKeys, then another committed change. Under every count of failed
/// rollbacks, with the renewal's own save left open too or not (where it
/// gets that far), alice's record never goes out twice at one version with
/// other content, and records go out again at the end.
#[test]
fn no_version_goes_out_twice_with_other_content() {
    let alice = user_keys("alice").0;
    for fails in [0, 1, 2, 3, 5, u32::MAX] {
        for (key_tx_left_open, bump) in [(false, false), (false, true), (true, false), (true, true)]
        {
            let f = Fixture::new();
            let mut served = Served::default();
            served.look(&f, "at the start");
            leave_open_with(&f, bump);
            rollbacks_fail(fails);
            {
                let store = f.core().store();
                let _ = store.set_user_cert(&alice, b"a cert changed after the leak");
                let _ = store.bump_version(&alice);
            }
            served.look(&f, "after the change");
            f.clock.advance(336 * DAY_MS as i64);
            LEAVE_KEY_TX_OPEN.with(|x| x.set(key_tx_left_open));
            served.look(&f, "with a renewal due");
            served.look(&f, "again");
            LEAVE_KEY_TX_OPEN.with(|x| x.set(false));
            rollbacks_fail(0);
            served.look(&f, "once rollbacks work");
            let _ = f.core().store().bump_version(&alice);
            served.look(&f, "after a committed change");
            mono_advance(&f, RENEW_RETRY_MS);
            served.look(&f, "after the retry wait");
            assert_eq!(
                own(f.core()).len(),
                2,
                "{fails} failed rollbacks, key save left open {key_tx_left_open}, \
                 leak bumped {bump}: records out again"
            );
        }
    }
}
