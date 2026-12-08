//! The keep plan of §9.1 costs time in step with what a node holds, not its
//! square (the follow-up on pull request #81). A thief of an operator key
//! can grow the key's chain without end, since its Endorsements are
//! stored, and each fetch round builds the plan again. When each live
//! Endorsement scanned every earlier one of its signer, what this test
//! times took about 5.6 s on a chain of 8192 statements in a debug build,
//! some 15 times what a quarter of it took. A binary of its own, with one test, so no other test
//! shares its CPU while it times.
mod common;
use std::time::{Duration, Instant};

use common::*;
use mm_admission::ids::Oid;
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{Source, TrustSet};

/// A trust set where op2 has signed `pairs` NodeCerts, each endorsed by
/// op2 1 ms later, all within one quota window, so every Endorsement's
/// quota keeps every earlier one: `2 × pairs` statements above its
/// genesis ones. The NodeCert a quarter of the way up never arrives (a
/// missing link); op2 then revokes itself with its `last_good` halfway up,
/// and 64 more Revocations of itself wait for made-up `last_good`s.
fn chain(seed: u64, pairs: usize) -> (Mesh, TrustSet) {
    let mut m = Mesh::new(seed);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let rogue = Source::Peer(m.nodes["n4"].key.kid());
    let mut objs: Vec<SignedObject> = Vec::new();
    for i in 0..pairs as u64 {
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0, T0 + 300 * DAY), hlc(T0) + 2 * i);
        let e = m.endorse("op2", &c, hlc(T0) + 2 * i + 1);
        objs.push(c);
        objs.push(e);
    }
    let missing = objs[pairs / 2].oid();
    let last_good = objs[pairs].oid();
    let base = hlc(T0) + 2 * pairs as u64 + 10;
    let op2 = m.ops["op2"].key.kid();
    let revoke = |m: &mut Mesh, last_good: Oid, at: u64| {
        let o = m.ops.get_mut("op2").unwrap();
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            m.mesh,
            Revocation {
                subject: op2,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(last_good),
                evidence: vec![],
            },
            at,
        )
        .unwrap()
    };
    objs.push(revoke(&mut m, last_good, base));
    for i in 0..64u32 {
        let mut lg = [0u8; 32];
        lg[28..].copy_from_slice(&(i + 1).to_be_bytes());
        objs.push(revoke(&mut m, Oid(lg), base + 1 + u64::from(i)));
    }
    for o in objs {
        if o.oid() != missing {
            let _ = t.insert_from(o, rogue);
        }
    }
    (m, t)
}

/// The least of three timings of what a fetch round and an alert pass
/// build from the plan: the links to fetch, the NodeCerts to fetch, the
/// chain alerts and the pruner's keep list.
fn round(t: &TrustSet) -> (Duration, usize) {
    let mut best = Duration::MAX;
    let mut kept = 0;
    for _ in 0..3 {
        let at = Instant::now();
        let links = t.missing_link_details(T0);
        let subjects = t.missing_subjects(T0);
        let alerts = t.chain_alerts(T0);
        let kept_links = t.kept_links(T0);
        best = best.min(at.elapsed());
        assert!(!links.is_empty(), "the walk breaks at the missing link");
        std::hint::black_box((subjects, alerts));
        kept = kept_links.len();
    }
    (best, kept)
}

/// A chain of 8192 statements against one of 2048 (in the slow suite; in
/// CI, to keep its test step short, 4096 against 1024): four times the
/// statements take at most eight times as long (twice what linear growth
/// takes, half of what growth with the square takes), and the keep plan
/// still keeps the chain up to the `last_good`.
#[test]
// With `plan-check` every plan also builds the reference, whose cost is the
// square of the chain, so the timing would measure that instead.
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check builds the quadratic reference with every plan"
)]
fn a_rounds_keep_plan_grows_in_step_with_the_chain() {
    let pairs = if cfg!(feature = "slow-tests") {
        1024
    } else {
        512
    };
    // Built side by side, before anything is timed.
    let (small, large) = std::thread::scope(|s| {
        let small = s.spawn(|| chain(36_100, pairs).1);
        let large = chain(36_101, 4 * pairs).1;
        (small.join().unwrap(), large)
    });
    assert!(large.len() >= 8 * pairs, "{} held", large.len());
    // Warm both up once (allocator, caches).
    let _ = (round(&small), round(&large));
    let (s, kept_small) = round(&small);
    let (l, kept_large) = round(&large);
    let ratio = l.as_secs_f64() / s.as_secs_f64().max(1e-6);
    eprintln!(
        "keep plan: {} statements {s:?} ({kept_small} kept), {} statements {l:?} ({kept_large} kept), ratio {ratio:.2}",
        2 * pairs,
        8 * pairs
    );
    assert!(
        kept_small >= pairs && kept_large >= 4 * pairs,
        "{kept_small} {kept_large}"
    );
    assert!(
        ratio < 8.0,
        "a chain four times as long took {ratio:.1} times as long: {s:?} against {l:?}"
    );
}
