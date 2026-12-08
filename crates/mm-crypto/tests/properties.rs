//! Property tests over the whole mail path.

use crate::common;

use common::*;
use mm_core::types::{ReceiptRequest, RejectCode, Which};
use mm_crypto::evidence;
use mm_crypto::seal::SealOptions;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Any text, with any options, reaches every recipient intact, and the
    /// evidence shows each device could open it.
    #[test]
    fn seal_open_round_trip(
        seed in any::<u64>(),
        text in "[ -~]{0,3000}",
        compress in any::<bool>(),
        certified in any::<bool>(),
        n in 1usize..4,
    ) {
        let mut w = World::new(seed, 2, 0);
        let a = w.add_user("a", 0, 1);
        let rcpts: Vec<usize> = (0..n).map(|i| w.add_user(&format!("r{i}"), i % 2, 1)).collect();
        let sm = w.compose(a, &rcpts, &text, ReceiptRequest { read: true, certified_read: certified });
        let sent = w.submit(a, &sm, &rcpts, SealOptions { compress, certified }, |_| {});
        let mut statements = vec![];
        for &u in &rcpts {
            let filed = w.file(&sent, u);
            let delivered = w.deliver(&filed, u, 0).unwrap();
            let g = w.release(u, 0, &delivered, Which::K2, &filed.k2, delivered.delivery.oid());
            let k2 = w.check_grant(&filed, u, 0, &delivered, Which::K2, delivered.delivery.oid(), &g).unwrap();
            statements.extend([filed.entry.accept.clone(), delivered.delivery.object().clone(), g.release.clone()]);
            let k3 = if certified {
                let open = w.sign_device(&w.users[u].devices[0], mm_crypto::receipt::certified_open(sent.msg_id, delivered.delivery.oid()));
                let g3 = w.release(u, 0, &delivered, Which::K3, filed.k3.as_ref().unwrap(), open.oid());
                let k3 = w.check_grant(&filed, u, 0, &delivered, Which::K3, open.oid(), &g3).unwrap();
                statements.extend([open, g3.release.clone()]);
                Some(k3)
            } else {
                None
            };
            let opened = w.open_mail(&filed, u, 0, &delivered, &k2, k3.as_deref()).unwrap();
            prop_assert_eq!(&opened.sender.message.body().parts[0].content, &text.as_bytes().to_vec());
        }
        let report = evidence::verify(&w.evidence(a, &sent, &rcpts, statements, vec![]), &w.mesh, &w.dir, &w.limits).unwrap();
        for &u in &rcpts {
            prop_assert!(report.could_open(&w.users[u].mailbox, &kid_of(&w.users[u].devices[0])));
        }
    }

    /// A single flipped bit anywhere in the sealed body is caught before
    /// delivery (msg_id no longer recomputes).
    #[test]
    fn body_bit_flips_are_caught(seed in any::<u64>(), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let mut w = World::new(seed, 2, 1);
        let sm = w.compose(0, &[1], "flip", ReceiptRequest::default());
        let sent = w.submit(0, &sm, &[1], SealOptions::default(), |_| {});
        let mut filed = w.file(&sent, 1);
        let i = at.index(filed.entry.sealed_body.len());
        filed.entry.sealed_body[i] ^= 1 << bit;
        prop_assert_eq!(w.deliver(&filed, 1, 0).unwrap_err(), RejectCode::EntryInvalid);
    }
}
