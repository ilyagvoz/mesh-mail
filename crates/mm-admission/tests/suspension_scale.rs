//! The allied rule's suspension test (§6.8) costs time in step with the
//! votes held, not their square. A thief of one operator key can sign
//! suspension votes without end, and each is stored; the allied rule asks
//! whether a node or an operator is suspended at many dates (τ, each
//! endorsement's, each vote's). When each answer read every vote against
//! the subject, each vote's quota read its signer's whole chain and each
//! vote counted the distinct voters again, this test's allied rule took
//! about 7.8 s with 2 × 1024 votes by one key in a debug build, 54 times
//! what a quarter of them took. A binary of its own, with one test, so no
//! other test shares its CPU while it times.
mod common;
use std::time::{Duration, Instant};

use common::*;
use mm_admission::cbor::Value;
use mm_admission::ids::NodeId;
use mm_admission::mint;
use mm_admission::object::{SignedObject, SuspensionVote, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, NodeStatus, TrustSet};

/// A trust set where op2 has signed `votes` suspension votes against node
/// n1 and as many against operator op1, spread over four days whatever
/// their number, while op3 certifies a node for every eight votes,
/// endorsed by op1 and op3, so the allied rule asks whether op1 was
/// suspended at each endorsement's date. With a suspension period of one
/// day, the window of distinct voters slides along the votes; op3's one
/// vote against n1, with op2's first ones (the rest are over op2's
/// `suspend_quota`), suspends n1 for the first day only. By τ, six days
/// on, every node is allied, as without the votes.
fn mesh(seed: u64, votes: u64) -> TrustSet {
    // An endorse_quota that never bites, so every node of op3's stays
    // allied.
    let mut m = Mesh::new_with(
        seed,
        vec![
            (2, Value::Uint(1_000_000)),
            (4, Value::Uint(DAY)),
            (5, Value::Uint(5)),
        ],
    );
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let mesh = m.mesh;
    let n1 = m.nodes["n1"].key.kid();
    let op1 = m.ops["op1"].key.kid();
    let mut objs: Vec<SignedObject> = Vec::new();
    let o = m.ops.get_mut("op3").unwrap();
    let v = SuspensionVote {
        subject: n1,
        subject_kind: revoke::NODE,
        reason: 2,
        evidence: vec![],
        note: String::new(),
    };
    objs.push(mint::suspension_vote(&o.key, &mut o.chain, mesh, v, hlc(T0)).unwrap());
    let spacing = 4 * DAY / votes;
    for i in 0..votes {
        let at = hlc(T0 + 1 + i * spacing);
        let o = m.ops.get_mut("op2").unwrap();
        for (subject, kind, at) in [(n1, revoke::NODE, at), (op1, revoke::OPERATOR, at + 1)] {
            let v = SuspensionVote {
                subject,
                subject_kind: kind,
                reason: 2,
                evidence: vec![],
                note: String::new(),
            };
            objs.push(mint::suspension_vote(&o.key, &mut o.chain, mesh, v, at).unwrap());
        }
        if i % 8 == 0 {
            let k = SigningKey::generate(&mut m.rng);
            let c = m.cert_for(&k, "x", "op3", (T0, T0 + 300 * DAY), at + 2);
            objs.push(m.endorse("op1", &c, at + 3));
            objs.push(m.endorse("op3", &c, at + 3));
            objs.push(c);
        }
    }
    for o in objs {
        assert!(t.insert(o).unwrap().is_stored());
    }
    t
}

/// The least of `times` timings of the allied rule over every node the
/// set knows, on a fresh judge each time, with how many it found allied.
fn allied_rule(t: &TrustSet, times: usize) -> (Duration, usize, usize) {
    let nodes: Vec<NodeId> = t.known_nodes();
    let mut best = Duration::MAX;
    let mut allied = 0;
    for _ in 0..times {
        let at = Instant::now();
        let j = t.judge(T0 + 6 * DAY, ClockState::Synced);
        let statuses: Vec<NodeStatus> = nodes.iter().map(|n| j.node(n)).collect();
        best = best.min(at.elapsed());
        allied = statuses.iter().filter(|s| s.is_allied()).count();
    }
    (best, allied, nodes.len())
}

/// 2 × 2048 votes by one key against 2 × 512 (in the slow suite, 2 × 8192
/// against 2 × 2048): four times the votes take at most eight times as
/// long (twice what linear growth takes, half of what growth with the
/// square takes), and every node is still allied.
#[test]
// With `plan-check` every suspension answer is also worked out the old way,
// whose cost is the square of the votes, so the timing would measure that.
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check works out every suspension the quadratic way too"
)]
fn the_allied_rule_grows_in_step_with_one_keys_votes() {
    let votes = if cfg!(feature = "slow-tests") {
        2048
    } else {
        512
    };
    // Built side by side, before anything is timed.
    let (small, large) = std::thread::scope(|s| {
        let small = s.spawn(|| mesh(36_300, votes));
        let large = mesh(36_301, 4 * votes);
        (small.join().unwrap(), large)
    });
    // Warm both up once (allocator, caches).
    let _ = (allied_rule(&small, 1), allied_rule(&large, 1));
    let (s, allied_small, nodes_small) = allied_rule(&small, 3);
    let (l, allied_large, nodes_large) = allied_rule(&large, 3);
    let ratio = l.as_secs_f64() / s.as_secs_f64().max(1e-6);
    eprintln!(
        "allied rule: {} votes {s:?} ({allied_small} of {nodes_small} allied), {} votes {l:?} ({allied_large} of {nodes_large} allied), ratio {ratio:.2}",
        2 * votes,
        8 * votes
    );
    assert_eq!(allied_small, nodes_small, "every node allied");
    assert_eq!(allied_large, nodes_large, "every node allied");
    assert!(
        ratio < 8.0,
        "four times the votes took {ratio:.1} times as long: {s:?} against {l:?}"
    );
}
