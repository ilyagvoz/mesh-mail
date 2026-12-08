//! Design v1.4 row 35 (f): what a node remembers of the junk charges that
//! wait on an Endorsement's signer stays within its per-peer bounds, however
//! often colluding peers make it drop the same NodeCert. A binary of its
//! own, with one test, so the memory it reads is this test's alone.
use crate::common;
use common::*;
use mm_admission::mint::{self, Chain};
use mm_admission::object::SignedObject;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{MAX_PENDING_PER_PEER, Source, TrustSet};

/// The resident memory of this process in KiB, where the system tells it.
fn rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmRSS:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// Fillers a dropper sends to push its own copy of the NodeCert out of its
/// pending store: NodeKeys under made-up node keys, which wait for their
/// signer and are dropped uncharged (the gap the follow-up on other waiting
/// objects covers).
fn fillers(m: &mut Mesh, n: usize, base: u64) -> Vec<SignedObject> {
    (0..n as u64)
        .map(|j| {
            let nk = SigningKey::generate(&mut m.rng);
            mint::node_keys(
                &nk,
                m.mesh,
                1,
                [7; 32],
                (T0, T0 + 10 * DAY),
                hlc(T0) + base + j,
            )
            .unwrap()
        })
        .collect()
}

/// Two peers hold 512 Endorsements each of one junk NodeCert X under
/// made-up keys, half waiting and half among their waiting charges; two
/// more resend X between fillers, so their overflow drops X 40 times
/// each. Each drop of X waits on X's endorsers. When every such entry kept
/// its own list of them, memory grew some 26 MB here, and over a gigabyte
/// at 256 drops each (the Architect's second look at pull request #56).
/// Now an entry holds at most one key, and what it waits on is looked up
/// when it comes due: here it grows about half a megabyte.
#[test]
fn f_repeated_drops_of_an_endorsed_nodecert_keep_memory_bounded() {
    const FAKERS: usize = 2;
    const DROPPERS: usize = 2;
    const DROPS: usize = 40;
    let mut m = Mesh::new(35_080);
    let mut t = TrustSet::new(m.genesis.clone()).unwrap();
    t.set_now(T0, SYNCED);
    let o = SigningKey::generate(&mut m.rng);
    let k = SigningKey::generate(&mut m.rng);
    let req = mint::join_request(&k, &m.mesh, &o.kid(), "junk", &mut m.rng);
    let x = mint::node_cert(
        &o,
        &mut Chain::new(),
        m.mesh,
        &req,
        "junk",
        3,
        (T0, T0 + 300 * DAY),
        None,
        hlc(T0),
    )
    .unwrap();
    let mut fakes = Vec::new();
    for _ in 0..FAKERS * 2 * MAX_PENDING_PER_PEER {
        let f = SigningKey::generate(&mut m.rng);
        fakes.push(mint::endorse(&f, &mut Chain::new(), m.mesh, &x, 3, hlc(T0) + 1).unwrap());
    }
    // Two sets of fillers, sent in turn, so each round drops X once.
    let n = MAX_PENDING_PER_PEER - 1;
    let a = fillers(&mut m, n, 1_000);
    let b = fillers(&mut m, n, 2_000);
    let fakers: Vec<Source> = (0..FAKERS)
        .map(|_| Source::Peer(SigningKey::generate(&mut m.rng).kid()))
        .collect();
    let droppers: Vec<Source> = (0..DROPPERS)
        .map(|_| Source::Peer(SigningKey::generate(&mut m.rng).kid()))
        .collect();

    let before = rss_kib();
    for (p, chunk) in fakers.iter().zip(fakes.chunks(2 * MAX_PENDING_PER_PEER)) {
        for e in chunk {
            let _ = t.insert_from(e.clone(), *p);
        }
    }
    for p in &droppers {
        for f in [&x].into_iter().chain(&a) {
            let _ = t.insert_from(f.clone(), *p);
        }
        for _ in 0..DROPS {
            for f in b.iter().chain([&x]).chain(&a) {
                let _ = t.insert_from(f.clone(), *p);
            }
        }
    }
    let _ = t.take_junk();
    let after = rss_kib();
    assert!(!t.contains(&x.oid()));
    if let (Some(before), Some(after)) = (before, after) {
        let grew = after.saturating_sub(before);
        println!("resident memory grew {grew} KiB");
        assert!(grew < 4 * 1024, "resident memory grew {grew} KiB");
    } else {
        println!("this system tells no resident memory: bound not checked");
    }
}
