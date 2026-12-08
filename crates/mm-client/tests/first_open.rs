//! The first mailboxes a process opens, on several threads at once, all take
//! their keys.
//!
//! SQLCipher finishes its own start-up after SQLite reports itself started,
//! so a second thread could send its key before SQLCipher was ready and see
//! a good key refused ("An error occurred with PRAGMA key or rekey"). That
//! only happens on a process's first opens, so this file holds this one test
//! and runs in a fresh process: keep other tests out of it. To stress it,
//! run the test binary in a loop, several loops at once.

use crate::common;

use std::sync::{Arc, Barrier};

use common::{Device, T0};
use mm_client::testing::{FakeNode, ManualClock};

#[test]
fn mailboxes_opened_at_once_on_a_fresh_process_all_take_their_keys() {
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let address = format!("user{t}@north");
                let node = FakeNode::new();
                node.add_user(&address);
                let device = Device::new(&address, &ManualClock::new(T0));
                barrier.wait();
                drop(device.open(&node));
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a mailbox failed to open");
    }
}
