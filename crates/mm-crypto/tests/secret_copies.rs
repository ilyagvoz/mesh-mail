//! Secret copies left in freed memory when a buffer grows (the Architect's
//! first look at pull request #11, "zeroising"). A vector that grows is
//! reallocated: its old block, which held escrowed key halves, a content
//! key or wrap secrets, is freed without being wiped (a moved-from entry
//! wipes nothing). So the steps that hold such secrets must fill buffers
//! sized once. The instrumented allocator counts reallocations; this file
//! holds one test, because the counts are shared by every thread of the
//! binary.

mod common;

use std::alloc::System;

use common::*;
use mm_core::cbor;
use mm_core::types::mail::{recipient_list_from, recipient_list_value};
use mm_core::types::{DisclosedCapsule, DisclosedWrap, EvidenceBundle, RecipientEntry};
use mm_crypto::SecureRng;
use mm_crypto::seal::{self, Destination, SealOptions};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// Reallocations inside `f`.
fn reallocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let region = Region::new(GLOBAL);
    let out = f();
    (out, region.change().reallocations)
}

fn entries(w: &mut World, n: usize) -> Vec<RecipientEntry> {
    (0..n)
        .map(|i| RecipientEntry {
            mailbox: mm_core::ids::MailboxId([i as u8; 16]),
            uik: mm_core::ids::Kid(w.rng.bytes()),
            mek: mm_core::ids::Kid(w.rng.bytes()),
            enc1: w.rng.bytes::<32>().to_vec(),
            ct1: [w.rng.bytes::<32>(), w.rng.bytes::<32>()].concat()[..48].to_vec(),
            kw: [7; 48],
            k2: w.rng.bytes(),
            k3: Some(w.rng.bytes()),
        })
        .collect()
}

#[test]
fn secret_holding_steps_never_grow_a_buffer() {
    let mut w = World::new(6161, 3, 1);
    let limits = w.limits;

    // 1. The destination parses an opened recipient list (mm-core): the
    //    entry vector holds every escrowed K2 and K3.
    let list = entries(&mut w, 20);
    let mut tree = recipient_list_value(&list);
    let (parsed, n) = reallocations(|| recipient_list_from(&tree, &limits).unwrap());
    tree.wipe();
    assert_eq!(parsed.len(), 20);
    assert_eq!(n, 0, "parsing a recipient list reallocated {n} times");
    drop(parsed);

    // 2. The sender seals a recipient list: its CBOR encoding holds every
    //    escrowed key half before it is padded and sealed.
    let home = w.users[1].home;
    let dest = Destination {
        node: w.nodes[home].id(),
        release_epoch: w.nodes[home].release_epoch,
        release_pk: w.nodes[home].release.public_key(),
    };
    let mesh = w.mesh;
    let msg_id = mm_core::MessageId(w.rng.bytes());
    let few = entries(&mut w, 8);
    let value = recipient_list_value(&few);
    let (encoded, n) = reallocations(|| cbor::encode_exact(&value));
    assert_eq!(n, 0, "encoding a recipient list reallocated {n} times");
    assert_eq!(encoded, cbor::encode(&value));
    drop(value);
    // Sealing a list of 1 to 40 entries: one benign reallocation per entry
    // (the CBOR map builder of `to_value`, which moves no secret bytes) and
    // a fixed number besides, so the encoding never grew (a growing buffer
    // adds one reallocation per doubling of the list).
    let all = entries(&mut w, 40);
    let sizes = [1usize, 2, 5, 10, 20, 40];
    let mut counts = vec![];
    for n in sizes {
        let (_, r) = reallocations(|| {
            seal::seal_recipient_list(&mut w.rng, &mesh, &dest, &msg_id, &all[..n], &limits)
                .unwrap()
        });
        counts.push(r);
    }
    let fixed: Vec<isize> = counts
        .iter()
        .zip(sizes)
        .map(|(c, n)| *c as isize - n as isize)
        .collect();
    assert!(
        fixed.iter().all(|c| *c == fixed[0]),
        "sealing lists of {sizes:?} entries reallocated {counts:?} times: the encoding grew"
    );
    let sealed =
        seal::seal_recipient_list(&mut w.rng, &mesh, &dest, &msg_id, &few, &limits).unwrap();
    // The sealed list opens to the same entries.
    let opened = mm_crypto::node::open_recipient_list(
        &w.nodes[home].release,
        &mesh,
        &dest.node,
        &msg_id,
        dest.release_epoch,
        &sealed,
        &limits,
    )
    .unwrap();
    assert_eq!(opened, few);

    // 3. The sender's device seals one message to n recipients on one
    //    node. Each destination's entries, which hold the escrowed key
    //    halves, are gathered into a vector sized once. Sealing does one
    //    benign reallocation per recipient (a CBOR map builder, which moves
    //    no secret bytes); a growing entry vector adds one more at 5 and at
    //    9 recipients (capacity 4, then 8). So the count must rise by the
    //    same step for every added recipient.
    let mut m = World::new(6162, 2, 12);
    let own = seal::OwnMailbox {
        mailbox: m.users[0].mailbox,
        mek: m.users[0].mek.public(),
    };
    let dests = m.destinations();
    let mesh = m.mesh;
    let sm = m.compose(0, &[12], "many", ReceiptRequestExt::plain());
    let mut counts = vec![];
    for n in 1..=12 {
        let recipients: Vec<_> = (12..12 + n).map(|u| m.recipient(u)).collect();
        let ((), r) = reallocations(|| {
            seal::seal_message(
                &mut m.rng,
                &mesh,
                &sm,
                &recipients,
                &dests,
                &own,
                SealOptions {
                    compress: false,
                    certified: true,
                },
                &limits,
            )
            .map(|_| ())
            .unwrap()
        });
        counts.push(r);
    }
    let steps: Vec<usize> = counts.windows(2).map(|p| p[1] - p[0]).collect();
    assert!(
        steps.iter().all(|s| *s == steps[0]),
        "sealing to 1..=12 recipients reallocated {counts:?} times: a per-node vector grew"
    );

    // 4. The evidence file holds the CEK, the wrap secrets and capsule
    //    keys: decoding it fills sized vectors, and encoding it writes one
    //    buffer of exact size.
    let mut file = EvidenceBundle {
        statements: vec![],
        certificates: vec![],
        revocations: vec![],
        envelopes: vec![],
        sealed_body: vec![1; 64],
        cek: Some(w.rng.bytes()),
        wraps: (0..12)
            .map(|i| DisclosedWrap {
                mailbox: mm_core::ids::MailboxId([i; 16]),
                rs: w.rng.bytes(),
                key_bundle: mm_core::ids::Oid(w.rng.bytes()),
            })
            .collect(),
        capsules: vec![],
        list_hashes: None,
        committed: vec![],
    };
    file.capsules = (0..6)
        .map(|_| DisclosedCapsule {
            digest: w.rng.bytes(),
            capsule: vec![3; 80],
            key: w.rng.bytes(),
            nonce: [5; 12],
        })
        .collect();
    let bytes = file.to_bytes();
    let (back, n) = reallocations(|| EvidenceBundle::decode(&bytes, 1 << 20, &limits).unwrap());
    assert_eq!(back, file);
    assert_eq!(n, 0, "decoding an evidence file reallocated {n} times");
    drop(back);

    // Encoding it: the same count for 1 and for 60 disclosed wraps, so the
    // encoding (which holds the CEK and every wrap secret) never grew.
    let mut counts = vec![];
    for keep in [1usize, 60] {
        let mut f = file.clone();
        f.wraps = (0..keep)
            .map(|i| DisclosedWrap {
                mailbox: mm_core::ids::MailboxId([i as u8; 16]),
                rs: w.rng.bytes(),
                key_bundle: mm_core::ids::Oid(w.rng.bytes()),
            })
            .collect();
        let (b, r) = reallocations(|| f.to_bytes());
        assert_eq!(EvidenceBundle::decode(&b, 1 << 20, &limits).unwrap(), f);
        counts.push(r);
    }
    assert_eq!(
        counts[0], counts[1],
        "encoding evidence files of two sizes reallocated {counts:?} times: the encoding grew"
    );
}

/// The harness has no plain-receipts helper of its own.
struct ReceiptRequestExt;

impl ReceiptRequestExt {
    fn plain() -> mm_core::types::ReceiptRequest {
        mm_core::types::ReceiptRequest {
            read: false,
            certified_read: false,
        }
    }
}
