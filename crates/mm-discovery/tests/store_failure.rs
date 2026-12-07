//! A discovery state that cannot be written is not handed on (§18.1,
//! row 36): a rotation whose new key could not be stored is undone and
//! made again once the store takes it, and a key from a peer that could
//! not be stored is answered "later". Slow: each failed write waits out
//! the store's 5-second busy timeout.

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use common::{Net, now_ms};
use mm_admission::beacon::DiscKey;
use mm_admission::object::{Revocation, revoke};
use mm_admission::sig::Signer;
use mm_admission::trust::ClockState;
use mm_discovery::{Discovery, DiscoveryConfig, DiscoveryParams, store, wire};
use mm_net::PeerId;
use mm_net::rpc::status;
use mm_testkit::LinkProfile;

/// Another connection holding the write lock: every write of
/// discovery's fails after the busy timeout until it is dropped.
fn hold_write_lock(dir: &std::path::Path) -> rusqlite::Connection {
    let c = rusqlite::Connection::open(dir.join(store::FILE_NAME)).unwrap();
    c.execute_batch("BEGIN EXCLUSIVE").unwrap();
    c
}

#[test]
fn a_key_that_cannot_be_stored_is_not_handed_on() {
    let net = Net::new(50, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let clock = {
        let t = t.clone();
        Arc::new(move || (t.load(Ordering::SeqCst), ClockState::Synced))
    };
    let dc = DiscoveryConfig::new(boot.identity().kid());
    let d = Discovery::open(dc, Some(kit.clone()), trust.clone(), clock, dir.path()).unwrap();

    // A revocation plans a rotation, stored while nothing holds the lock.
    let n3 = net.boot("N3");
    let id = n3.identity();
    let rev = mm_admission::mint::revoke_self(
        &id,
        n3.kit.trust_set().unwrap().mesh_id(),
        Revocation {
            subject: id.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: now_ms() - 60_000,
            last_good: None,
            evidence: Vec::new(),
        },
        mm_admission::mint::hlc(now_ms() - 60_000),
    )
    .unwrap();
    trust.write().unwrap().insert(rev).unwrap();
    d.tick();
    let (at, baseline) = d.planned_rotation().expect("planned");

    // Due, but the store is locked: no new key, still planned.
    t.store(at, Ordering::SeqCst);
    let lock = hold_write_lock(dir.path());
    d.tick();
    assert_eq!(d.current_key(), Some(kit.clone()), "undone");
    assert_eq!(d.stats().rotations, 0);
    let (_, b) = d.planned_rotation().expect("still planned");
    assert_eq!(b, baseline);

    // A key from a peer meanwhile: answered later, not taken.
    let cap = mm_discovery::keys::epoch_cap(at, &DiscoveryParams::default());
    let offered = DiscKey {
        epoch: cap - 10,
        key: [9; 32],
    };
    let n2 = PeerId(net.id("N2").0);
    let r = d.serve(n2, &wire::key_request(&offered));
    assert_eq!(r.status, status::RATE_LIMITED);
    assert_eq!(d.current_key(), Some(kit.clone()));

    // The store takes writes again: the peer's resend is taken, and kept.
    drop(lock);
    assert!(d.serve(n2, &wire::key_request(&offered)).is_ok());
    assert_eq!(d.current_key(), Some(offered.clone()));
    let saved = store::KeyStore::open_in(dir.path())
        .unwrap()
        .load()
        .unwrap();
    assert_eq!(saved.unwrap().ring.unwrap().current, offered);
}

/// The rotation itself, once the lock is gone, is made at the next tick
/// and stored.
#[test]
fn an_undone_rotation_is_made_once_the_store_takes_it() {
    let net = Net::new(51, LinkProfile::perfect());
    let boot = net.boot("N1");
    let kit = boot.kit.disc_key.clone().unwrap();
    let trust = Arc::new(RwLock::new(boot.kit.trust_set().unwrap()));
    let dir = tempfile::tempdir().unwrap();
    let t = Arc::new(AtomicU64::new(now_ms()));
    let clock = {
        let t = t.clone();
        Arc::new(move || (t.load(Ordering::SeqCst), ClockState::Synced))
    };
    let dc = DiscoveryConfig::new(boot.identity().kid());
    let d = Discovery::open(dc, Some(kit.clone()), trust, clock, dir.path()).unwrap();
    // The 30-day rotation, planned, then due while the store is locked.
    t.fetch_add(31 * 86_400_000, Ordering::SeqCst);
    d.tick();
    let (at, _) = d.planned_rotation().expect("planned");
    t.store(at, Ordering::SeqCst);
    let lock = hold_write_lock(dir.path());
    d.tick();
    assert_eq!(d.current_key(), Some(kit.clone()), "undone");
    assert!(d.planned_rotation().is_some(), "still planned");
    drop(lock);
    d.tick();
    assert_eq!(d.epoch(), kit.epoch + 1);
    let saved = store::KeyStore::open_in(dir.path())
        .unwrap()
        .load()
        .unwrap();
    assert_eq!(Some(saved.unwrap().ring.unwrap().current), d.current_key());
}
