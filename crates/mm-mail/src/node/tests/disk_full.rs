//! A full disk under the node's own store (`node.db`), with real failing
//! writes (`mm-faultdisk`, feature `fault-hooks`). A device is told busy,
//! as for a full mail store, never "internal error"; the mail it sent is
//! kept and goes once space returns. And a server restarted while its
//! disk is full comes up, answers busy, and takes mail again once space
//! returns.

use super::*;

/// The fixture's node directory.
fn dir(f: &Fixture) -> std::path::PathBuf {
    f.tmp.path().join("n1")
}

/// Fills (or frees) the node's own store alone: its database and its WAL,
/// not the mail store beside them.
fn node_store_full(f: &Fixture, full: bool) {
    for file in ["node.db", "node.db-wal"] {
        mm_faultdisk::set_full(&dir(f).join(file), full).unwrap();
    }
}

/// How many mails are filed in Bob's inbox, as `core` reads its store.
fn bob_inbox(core: &MailCore, f: &Fixture) -> usize {
    let (rows, _) = core
        .store()
        .entries(&f.bob.mailbox(), 0, 10_000, u32::MAX)
        .unwrap();
    rows.iter().filter(|r| r.1 == kind::INCOMING).count()
}

#[test]
fn a_full_node_store_tells_devices_busy_and_loses_nothing() {
    let f = Fixture::new();
    let (_, submission) = f.seal();
    node_store_full(&f, true);
    assert_eq!(
        Fixture::try_submit(f.core(), &f.alice.kid(), &submission),
        Err(status::BUSY),
        "a full node store must answer busy, not internal error"
    );
    assert!(
        mm_faultdisk::refused_writes(&dir(&f).join("node.db"))
            + mm_faultdisk::refused_writes(&dir(&f).join("node.db-wal"))
            > 0,
        "no write to the node store really failed"
    );
    assert_eq!(bob_inbox(f.core(), &f), 0);
    f.node.handle.check_store().unwrap();

    // Space returns: the device's next try goes through, and the mail is
    // filed once.
    node_store_full(&f, false);
    Fixture::submit(f.core(), &f.alice.kid(), &submission);
    assert_eq!(bob_inbox(f.core(), &f), 1);
    f.node.handle.check_store().unwrap();
}

#[test]
fn a_server_restarted_on_a_full_disk_starts_and_recovers() {
    let f = Fixture::new();
    f.send();
    assert_eq!(bob_inbox(f.core(), &f), 1);
    f.node.handle.shutdown();

    // The whole disk full: both stores, as on a real server.
    mm_faultdisk::set_full(&dir(&f), true).unwrap();
    let node = start(
        &f._rt,
        f.mesh,
        "n1",
        &["alice", "bob"],
        &[node_entry("n1")],
        f.tmp.path(),
        f.clock.clone(),
    );
    assert!(node.handle.is_running());
    let refused = mm_faultdisk::refused_writes(&dir(&f));
    let (_, submission) = f.seal();
    assert_eq!(
        Fixture::try_submit(&node.core, &f.alice.kid(), &submission),
        Err(status::BUSY)
    );
    assert!(mm_faultdisk::refused_writes(&dir(&f)) > refused);
    // What it held before is still there to read.
    assert_eq!(bob_inbox(&node.core, &f), 1);

    mm_faultdisk::set_full(&dir(&f), false).unwrap();
    Fixture::submit(&node.core, &f.alice.kid(), &submission);
    assert_eq!(bob_inbox(&node.core, &f), 2);
    node.handle.check_store().unwrap();
}
