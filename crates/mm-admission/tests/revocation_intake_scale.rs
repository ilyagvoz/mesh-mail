//! A peer's node Revocations cost a node time in step with what it holds,
//! not its square (design v1.4 rows 35 (d) and 40 (c)). Each Revocation a
//! peer sends starts a sweep for the Revocations that no longer decide;
//! when each sweep read every Revocation held, a thief of one operator key
//! who sent thousands of node Revocations, each with its NodeCert and
//! Endorsement, made storing them cost their square: 1568 statements took
//! 1.2 s in a debug build, four times as many some 20 s. Nor may the same
//! thief's Revocations of the key itself cost more than they do: worked
//! out again after each, the walks down the key's chain from each one's
//! `last_good` cost the square of their number times the chain's length.
//! A binary of its own, its tests run one at a time, so no other test
//! shares its CPU while one times.
mod common;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::*;
use mm_admission::cbor::Value;
use mm_admission::ids::Oid;
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{Source, TrustSet};

/// Held while a test times, so the two never share the CPU.
static ALONE: Mutex<()> = Mutex::new(());

/// What op2's stolen key makes for `nodes` new nodes: each one's NodeCert,
/// op2's Endorsement of it and op2's Revocation of it; and, if `twice`,
/// for every fourth, a second Revocation dated a day later, which decides
/// nothing the first does not (row 35 (d)) and is refused, so op2's chain
/// as held breaks there. With them, the `oid`s of op2's links among them
/// that are stored, in the order they were signed.
fn thief(m: &mut Mesh, nodes: usize, twice: bool) -> (Vec<SignedObject>, Vec<Oid>) {
    let mut objs = Vec::new();
    let mut links = Vec::new();
    for i in 0..nodes as u64 {
        let at = hlc(T0) + 8 * i;
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0 - 10 * DAY, T0 + 300 * DAY), at);
        let e = m.endorse("op2", &c, at + 1);
        links.push(e.oid());
        objs.push(e);
        objs.push(c);
        let o = m.ops.get_mut("op2").unwrap();
        let mut revoke = |effective: u64, at: u64| {
            mint::revoke_chained(
                &o.key,
                &mut o.chain,
                m.mesh,
                Revocation {
                    subject: k.kid(),
                    subject_kind: revoke::NODE,
                    reason: revoke::COMPROMISE,
                    effective,
                    last_good: None,
                    evidence: vec![],
                },
                at,
            )
            .unwrap()
        };
        let r = revoke(T0 - 2 * DAY, at + 2);
        links.push(r.oid());
        objs.push(r);
        if twice && i % 4 == 0 {
            objs.push(revoke(T0 - DAY, at + 3));
        }
    }
    (objs, links)
}

/// What the thief then makes of op2's key itself: `k` Revocations of it,
/// each naming the top of `links` as `last_good` and sitting on one more
/// link of op2's, which is never sent, so that none has its branch seen
/// whole and each is kept, open (row 40 (d)).
fn own(m: &mut Mesh, cert: &SignedObject, links: &[Oid], k: usize) -> Vec<SignedObject> {
    let at = hlc(T0) + 8 * links.len() as u64 + 100;
    let op2 = m.ops["op2"].key.kid();
    let _never_sent = m.endorse("op2", cert, at);
    let o = &m.ops["op2"];
    (0..k)
        .map(|i| {
            let mut chain = o.chain.clone();
            let r = Revocation {
                subject: op2,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0 - DAY - i as u64,
                last_good: links.last().copied(),
                evidence: vec![],
            };
            mint::revoke_chained(&o.key, &mut chain, m.mesh, r, at + 10 + i as u64).unwrap()
        })
        .collect()
}

/// Stores `objs` in `t` from a peer: the time it took, and how many it
/// stored and refused.
fn store(m: &Mesh, t: &mut TrustSet, objs: &[SignedObject]) -> (Duration, usize, usize) {
    let rogue = Source::Peer(m.nodes["n4"].key.kid());
    let (mut stored, mut refused) = (0, 0);
    let at = Instant::now();
    for o in objs {
        match t.insert_from(o.clone(), rogue) {
            Ok(r) if r.is_stored() => stored += 1,
            Ok(_) => {}
            Err(_) => refused += 1,
        }
    }
    (at.elapsed(), stored, refused)
}

/// The time a node takes to store what the thief sends, from a peer, and
/// how many it stored and refused.
fn intake(m: &Mesh, objs: &[SignedObject]) -> (Duration, TrustSet, usize, usize) {
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let (d, stored, refused) = store(m, &mut t, objs);
    (d, t, stored, refused)
}

/// The least of two timings.
fn timed(m: &Mesh, objs: &[SignedObject]) -> (Duration, TrustSet, usize, usize) {
    let (a, ..) = intake(m, objs);
    let (b, t, stored, refused) = intake(m, objs);
    (a.min(b), t, stored, refused)
}

/// Four times as many of a thief's node Revocations, with their NodeCerts
/// and Endorsements, take at most eight times as long to store (twice what
/// linear growth takes, half of what growth with the square takes), and
/// the node stores and refuses each as before: every NodeCert, Endorsement
/// and first Revocation, and none of the second ones.
#[test]
// With `plan-check` every sweep also works out the whole one, whose cost is
// what this test is to keep out, so the timing would measure that instead.
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check works out the whole sweep beside each one"
)]
fn a_peers_node_revocations_cost_in_step_with_what_is_held() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let nodes = if cfg!(feature = "slow-tests") {
        1024
    } else {
        384
    };
    let mut small = Mesh::new(36_200);
    let mut large = Mesh::new(36_201);
    let (few, _) = thief(&mut small, nodes, true);
    let (many, _) = thief(&mut large, 4 * nodes, true);
    let (s, _, stored_s, refused_s) = timed(&small, &few);
    let (l, t, stored_l, refused_l) = timed(&large, &many);
    let ratio = l.as_secs_f64() / s.as_secs_f64().max(1e-6);
    eprintln!(
        "intake: {} statements {s:?}, {} statements {l:?}, ratio {ratio:.2}",
        few.len(),
        many.len()
    );
    assert_eq!((stored_s, refused_s), (3 * nodes, nodes / 4));
    assert_eq!((stored_l, refused_l), (12 * nodes, nodes));
    assert!(t.len() >= 12 * nodes, "{} held", t.len());
    assert!(
        ratio < 8.0,
        "four times as many took {ratio:.1} times as long: {s:?} against {l:?}"
    );
}

/// Once the thief's chain is held, its Revocations of op2 itself, each
/// kept and open, cost no more for a chain four times as long: at most
/// two and a half times as long to store, where walking the chain from
/// each one's `last_good` after each one takes four. The walks that keep
/// links are short (`max_chain_run` 16), so what is walked for each does
/// not grow with the chain. The node stores every one.
#[test]
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check works out the whole sweep beside each one"
)]
fn a_keys_own_revocations_cost_no_more_for_a_long_chain() {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    let (nodes, k) = if cfg!(feature = "slow-tests") {
        (512, 96)
    } else {
        (192, 64)
    };
    let short = 16u64;
    let run = |seed: u64, nodes: usize| {
        let mut m = Mesh::new_with(seed, vec![(51, Value::Uint(short))]);
        let (chain, links) = thief(&mut m, nodes, false);
        let all = own(&mut m, &chain[1], &links, k);
        let mut best = None;
        for _ in 0..3 {
            let (_, mut t, ..) = intake(&m, &chain);
            let (d, stored, refused) = store(&m, &mut t, &all);
            assert_eq!((stored, refused), (k, 0), "of {k} Revocations of op2");
            best = Some(best.map_or(d, |b: Duration| b.min(d)));
        }
        (best.unwrap(), links.len())
    };
    let (s, ls) = run(36_300, nodes);
    let (l, ll) = run(36_301, 4 * nodes);
    let ratio = l.as_secs_f64() / s.as_secs_f64().max(1e-6);
    eprintln!(
        "own: {k} Revocations over {ls} links {s:?}, over {ll} links {l:?}, ratio {ratio:.2}"
    );
    assert!(
        ratio < 2.5,
        "a chain four times as long took {ratio:.1} times as long: {s:?} against {l:?}"
    );
}
