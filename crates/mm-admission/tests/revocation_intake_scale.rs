//! A peer's node Revocations cost a node time in step with what it holds,
//! not its square (design v1.4 rows 35 (d) and 40 (c)). Each Revocation a
//! peer sends starts a sweep for the Revocations that no longer decide;
//! when each sweep read every Revocation held, a thief of one operator key
//! who sent thousands of node Revocations, each with its NodeCert and
//! Endorsement, made storing them cost their square: 1568 statements took
//! 1.2 s in a debug build, four times as many some 20 s. A binary of its
//! own, with one test, so no other test shares its CPU while it times.
mod common;
use std::time::{Duration, Instant};

use common::*;
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{Source, TrustSet};

/// What op2's stolen key makes for `nodes` new nodes: each one's NodeCert,
/// op2's Endorsement of it and op2's Revocation of it; and, for every
/// fourth, a second Revocation dated a day later, which decides nothing
/// the first does not (row 35 (d)) and is refused.
fn thief(m: &mut Mesh, nodes: usize) -> Vec<SignedObject> {
    let mut objs = Vec::new();
    for i in 0..nodes as u64 {
        let at = hlc(T0) + 8 * i;
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0 - 10 * DAY, T0 + 300 * DAY), at);
        objs.push(m.endorse("op2", &c, at + 1));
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
        objs.push(revoke(T0 - 2 * DAY, at + 2));
        if i % 4 == 0 {
            objs.push(revoke(T0 - DAY, at + 3));
        }
    }
    objs
}

/// The time a node takes to store what the thief sends, from a peer, and
/// how many it stored and refused.
fn intake(m: &Mesh, objs: &[SignedObject]) -> (Duration, TrustSet, usize, usize) {
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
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
    (at.elapsed(), t, stored, refused)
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
    let nodes = if cfg!(feature = "slow-tests") {
        1024
    } else {
        384
    };
    let mut small = Mesh::new(36_200);
    let mut large = Mesh::new(36_201);
    let few = thief(&mut small, nodes);
    let many = thief(&mut large, 4 * nodes);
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
