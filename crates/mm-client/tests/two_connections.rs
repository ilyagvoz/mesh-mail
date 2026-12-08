//! The desktop app opens two connections to one mailbox: the window's and
//! the sync pass's. Both may seal an outbox item; it must still go out
//! once. (From the Tester's review probes; run pinned to one CPU, e.g.
//! `taskset -c 0`, to make the interleavings likely. `RACE_SENDS` sets the
//! number of messages; `OUTBOX_SENDS` the size of the queued outbox.)

use crate::common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use common::{Device, T0, draft};
use mm_client::testing::{FakeNode, ManualClock, SeededRng, TestCrypto};
use mm_client::{Client, ClientParts, Folder, KeyVault};

fn open_with_seed(dev: &Device, node: &FakeNode, seed: u64) -> Client {
    let parts = ClientParts {
        node: Box::new(node.link(&dev.address)),
        crypto: Box::new(TestCrypto::new(
            &dev.address,
            Box::new(dev.clock.clone()),
            Box::new(SeededRng::new(seed)),
        )),
        clock: Box::new(dev.clock.clone()),
        rng: Box::new(SeededRng::new(seed ^ 0xabcdef)),
        params: dev.params.clone(),
    };
    Client::open(
        &dev.path,
        &dev.address,
        dev.vault.as_ref() as &dyn KeyVault,
        parts,
    )
    .unwrap()
}

#[test]
fn the_window_and_the_sync_pass_never_seal_one_message_twice() {
    let node = FakeNode::new();
    let bob = node.add_user("bob@south");
    node.add_user("alice@north");
    node.simulate_devices("bob@south");
    let clock = ManualClock::new(T0);
    let alice = Device::new("alice@north", &clock);
    let mut ui = open_with_seed(&alice, &node, 11);
    ui.add_directory_records(&[bob]).unwrap();
    let sync = Arc::new(Mutex::new(open_with_seed(&alice, &node, 22)));

    let sends: usize = std::env::var("RACE_SENDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let stop = Arc::new(AtomicBool::new(false));
    let background = {
        let (sync, stop) = (Arc::clone(&sync), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = sync.lock().unwrap().sync_now();
            }
        })
    };
    for i in 0..sends {
        ui.send(&draft("bob@south", &format!("m{i}"), "body"))
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    background.join().unwrap();
    for _ in 0..50 {
        sync.lock().unwrap().sync_now().unwrap();
    }
    assert_eq!(ui.list(Folder::Sent).unwrap().len(), sends);
    assert_eq!(
        node.filed_for("bob@south"),
        sends,
        "every message filed exactly once"
    );
}

#[test]
fn a_full_outbox_drains_once_after_a_long_cut() {
    let node = FakeNode::new();
    let bob = node.add_user("bob@south");
    node.add_user("alice@north");
    node.simulate_devices("bob@south");
    let clock = ManualClock::new(T0);
    let mut alice = Device::new("alice@north", &clock);
    // A pass pulls at most this many pages: with four, pulling the log of
    // 400 messages back still takes a dozen passes, so paging across passes
    // stays covered at the smaller count.
    alice.params.pull_pages_per_pass = 4;
    let mut a = alice.open(&node);
    a.add_directory_records(&[bob]).unwrap();
    node.set_reachable(false);
    // A sync pass submits every sealed item that is due, so submitting does
    // not depend on the count: in CI 400 (four of the syncs made while cut
    // off), in the slow suite the review probe's 1500. `OUTBOX_SENDS` sets
    // it.
    let n: usize = std::env::var("OUTBOX_SENDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(if cfg!(feature = "slow-tests") {
            1500
        } else {
            400
        });
    for i in 0..n {
        a.send(&draft("bob@south", &format!("q{i}"), "queued"))
            .unwrap();
        if i % 100 == 0 {
            let _ = a.sync_now();
        }
    }
    assert_eq!(a.list(Folder::Outbox).unwrap().len(), n);
    node.set_reachable(true);
    clock.advance_ms(3_600_000);
    for _ in 0..200 {
        let r = a.sync_now().unwrap();
        if r.submitted == 0 && r.pulled == 0 && !r.more {
            break;
        }
    }
    assert_eq!(a.list(Folder::Outbox).unwrap().len(), 0);
    assert_eq!(node.filed_for("bob@south"), n);
}
