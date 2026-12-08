//! The keep plan of §9.1 costs time in step with what a node holds, not its
//! square (the follow-up on pull request #81). A thief of an operator key
//! can grow the key's chain without end, since its Endorsements are
//! stored, and each fetch round builds the plan again. When each live
//! Endorsement scanned every earlier one of its signer, what this test
//! times took about 5.6 s on a chain of 8192 statements in a debug build,
//! some 15 times what a quarter of it took. So too when the thief's chain
//! holds node Revocations: §6.8's test of each, as of its date, once judged
//! the key's whole chain afresh, and the plan walked a renewed node's whole
//! chain of renewals once for each of its NodeCerts. A binary of its own,
//! its tests timing in turns ([`CPU`]), so no other test shares its CPU
//! while one times.
mod common;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use common::*;
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint;
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{ClockState, NodeStatus, Source, TrustSet};

/// Shared by the tests while they build their trust sets, which they do
/// side by side, and held alone by each while it times: so no test times
/// while another builds or times.
static CPU: RwLock<()> = RwLock::new(());

/// A turn to build, alongside the other tests' builds.
fn build_turn() -> RwLockReadGuard<'static, ()> {
    CPU.read().unwrap_or_else(|e| e.into_inner())
}

/// A turn to time, alone.
fn timing_turn() -> RwLockWriteGuard<'static, ()> {
    CPU.write().unwrap_or_else(|e| e.into_inner())
}

/// `small` and `large` built side by side, in a build turn.
fn build_both<T: Send>(small: impl FnOnce() -> T + Send, large: impl FnOnce() -> T) -> (T, T) {
    let _turn = build_turn();
    std::thread::scope(|s| {
        let small = s.spawn(small);
        let large = large();
        (small.join().unwrap(), large)
    })
}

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

/// The least of `times` timings of what a fetch round and an alert pass
/// build from the plan: the links to fetch, the NodeCerts to fetch, the
/// chain alerts and the pruner's keep list.
fn round(t: &TrustSet, times: usize) -> (Duration, usize) {
    let mut best = Duration::MAX;
    let mut kept = 0;
    for _ in 0..times {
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
    let (small, large) = build_both(|| chain(36_100, pairs).1, || chain(36_101, 4 * pairs).1);
    assert!(large.len() >= 8 * pairs, "{} held", large.len());
    let _turn = timing_turn();
    // Warm both up once (allocator, caches).
    let _ = (round(&small, 1), round(&large, 1));
    let (s, kept_small) = round(&small, 3);
    let (l, kept_large) = round(&large, 3);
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
    // Freed within the turn, so no other test times while they are.
    drop((small, large));
}

/// A trust set where a thief of op2 has signed, for each of `n` fresh node
/// keys, a NodeCert, op2's endorsement of it and a Revocation of the node,
/// all within one quota window, with op1 and op3 endorsing every eighth of
/// the first 256 NodeCerts too: so each Revocation asks §6.8's test as of
/// its own date, and 32 (those whose NodeCert a quorum vouched for) have
/// rule K's power. `3 × n` statements of op2 above its genesis ones.
///
/// Stored as the node's own (`insert`): a peer's Revocations each start a
/// pass over every Revocation held (row 35 (d)), whose cost is not what
/// this test times.
fn node_revocations(seed: u64, n: u64) -> TrustSet {
    let mut m = Mesh::new(seed);
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    for i in 0..n {
        let at = hlc(T0) + 4 * i;
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0, T0 + 300 * DAY), at);
        let mut objs = vec![m.endorse("op2", &c, at + 1)];
        if i.is_multiple_of(8) && i < 256 {
            objs.push(m.endorse("op1", &c, at + 1));
            objs.push(m.endorse("op3", &c, at + 1));
        }
        objs.push(revoke_node(&mut m, k.kid(), at + 2));
        assert!(t.insert(c).unwrap().is_stored());
        for o in objs {
            assert!(t.insert(o).unwrap().is_stored());
        }
    }
    t
}

/// op2's Revocation of node `subject` for compromise, from the start.
fn revoke_node(m: &mut Mesh, subject: Kid, at: u64) -> SignedObject {
    let mesh = m.mesh;
    let o = m.ops.get_mut("op2").unwrap();
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        mesh,
        Revocation {
            subject,
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

/// A trust set where a thief of op2 renews one node's NodeCert `n` times,
/// each renewal endorsed by op2 and by op1, and before each renewal signs,
/// for a fresh node key, a NodeCert, its endorsement and a Revocation of
/// the node; at the end it revokes the renewed node too. So each
/// Revocation's test as of its date asks whether op2's endorsements fall
/// outside its quota, which for a renewal turns on that date (§6.6 rule
/// 3), and the keep plan pins the renewed node's whole chain of renewals
/// (§8.3). The first NodeCert renewed comes with op2's endorsement dated a
/// month later, and the link after it never arrives, hiding that fall in
/// `hlc`: so no Revocation's test has that endorsement in time. `5 × n + 4`
/// statements of op2 above its genesis ones.
fn renewals_between_revocations(seed: u64, n: u64) -> TrustSet {
    let mut m = Mesh::new(seed);
    m.backdating = true;
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let renewed = SigningKey::generate(&mut m.rng);
    let first = m.cert_for(&renewed, "x", "op2", (T0, T0 + 300 * DAY), hlc(T0) - 3);
    let late = m.endorse("op2", &first, hlc(T0 + 30 * DAY));
    let withheld = SigningKey::generate(&mut m.rng);
    let _ = m.cert_for(
        &withheld,
        "x",
        "op2",
        (T0, T0 + 300 * DAY),
        hlc(T0 + 30 * DAY) + 1,
    );
    let mut prev = Some(first.oid());
    for o in [first, late] {
        assert!(t.insert(o).unwrap().is_stored());
    }
    for i in 0..n {
        let at = hlc(T0) + 8 * i;
        let k = SigningKey::generate(&mut m.rng);
        let c = m.cert_for(&k, "x", "op2", (T0, T0 + 300 * DAY), at);
        let e = m.endorse("op2", &c, at + 1);
        let r = revoke_node(&mut m, k.kid(), at + 2);
        let mesh = m.mesh;
        let o = m.ops.get_mut("op2").unwrap();
        let req = mint::join_request(&renewed, &mesh, &o.key.kid(), "x", &mut m.rng);
        let next = mint::node_cert(
            &o.key,
            &mut o.chain,
            mesh,
            &req,
            "op2",
            3,
            (T0, T0 + 300 * DAY),
            prev,
            at + 3,
        )
        .unwrap();
        prev = Some(next.oid());
        let by_op2 = m.endorse("op2", &next, at + 4);
        let by_op1 = m.endorse("op1", &next, at + 4);
        for o in [c, e, r, next, by_op2, by_op1] {
            assert!(t.insert(o).unwrap().is_stored());
        }
    }
    let last = revoke_node(&mut m, renewed.kid(), hlc(T0) + 8 * n);
    assert!(t.insert(last).unwrap().is_stored());
    t
}

/// The least of `times` timings of a fetch round's keep plan and of the
/// allied rule for every node held, with how many nodes are revoked and
/// how many links the plan keeps.
fn judged(t: &TrustSet, times: usize) -> (Duration, Duration, usize, usize) {
    let (mut plan, mut allied) = (Duration::MAX, Duration::MAX);
    let (mut revoked, mut kept) = (0, 0);
    for _ in 0..times {
        let at = Instant::now();
        kept = std::hint::black_box(t.kept_links(T0)).len();
        plan = plan.min(at.elapsed());
        let at = Instant::now();
        let j = t.judge(T0, ClockState::Synced);
        revoked = t
            .known_nodes()
            .iter()
            .filter(|n| j.node(n) == NodeStatus::Revoked)
            .count();
        allied = allied.min(at.elapsed());
    }
    (plan, allied, revoked, kept)
}

/// 2048 node Revocations by one key against 512 (in the slow suite, 8192
/// against 2048): four times the Revocations take at most eight times as
/// long, for the keep plan and for the allied rule over every node, and
/// the Revocations with rule K's power revoke their nodes. When each
/// Revocation's dated test judged the key's whole chain, a plan with 512
/// of them took 2.8 s in a debug build, four times what 256 took.
#[test]
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check builds the quadratic reference with every plan"
)]
fn node_revocations_by_one_key_are_judged_in_step_with_the_chain() {
    let n = if cfg!(feature = "slow-tests") {
        2048
    } else {
        512
    };
    let (small, large) = build_both(
        || node_revocations(36_200, n),
        || node_revocations(36_201, 4 * n),
    );
    let _turn = timing_turn();
    let _ = (judged(&small, 1), judged(&large, 1));
    let (sp, sa, s_revoked, _) = judged(&small, 3);
    let (lp, la, l_revoked, _) = judged(&large, 3);
    let plan = lp.as_secs_f64() / sp.as_secs_f64().max(1e-6);
    let allied = la.as_secs_f64() / sa.as_secs_f64().max(1e-6);
    eprintln!(
        "node Revocations: {n}: plan {sp:?}, allied rule {sa:?} ({s_revoked} revoked); \
         {}: plan {lp:?}, allied rule {la:?} ({l_revoked} revoked); ratios {plan:.2}, {allied:.2}",
        4 * n
    );
    // Those whose NodeCert a quorum vouched for, however long the chain.
    assert!(
        s_revoked == 32 && l_revoked == 32,
        "{s_revoked} {l_revoked}"
    );
    assert!(
        plan < 8.0,
        "four times the Revocations took {plan:.1} times as long a plan: {sp:?} against {lp:?}"
    );
    assert!(
        allied < 8.0,
        "four times the Revocations took {allied:.1} times as long to judge: {sa:?} against {la:?}"
    );
    // Freed within the turn, so no other test times while they are.
    drop((small, large));
}

/// 512 renewals of one node between as many node Revocations, against 128
/// (in the slow suite, 2048 against 512): four times as many take at most
/// eight times as long, for the keep plan and for the allied rule over
/// every node; the renewed node is revoked, and the plan keeps its chain of
/// renewals. When each Revocation's dated test swept every renewal afresh
/// and the plan walked the chain of renewals once for each NodeCert, a plan
/// with 512 of them took 4.7 s in a debug build, 17 times what 128 took.
#[test]
#[cfg_attr(
    feature = "plan-check",
    ignore = "plan-check builds the quadratic reference with every plan"
)]
fn renewals_between_node_revocations_are_judged_in_step_with_the_chain() {
    let n = if cfg!(feature = "slow-tests") {
        512
    } else {
        128
    };
    let (small, large) = build_both(
        || renewals_between_revocations(36_300, n),
        || renewals_between_revocations(36_301, 4 * n),
    );
    let _turn = timing_turn();
    let _ = (judged(&small, 1), judged(&large, 1));
    let (sp, sa, s_revoked, s_kept) = judged(&small, 3);
    let (lp, la, l_revoked, l_kept) = judged(&large, 3);
    let plan = lp.as_secs_f64() / sp.as_secs_f64().max(1e-6);
    let allied = la.as_secs_f64() / sa.as_secs_f64().max(1e-6);
    eprintln!(
        "renewals between node Revocations: {n}: plan {sp:?} ({s_kept} kept), allied rule {sa:?} \
         ({s_revoked} revoked); {}: plan {lp:?} ({l_kept} kept), allied rule {la:?} ({l_revoked} \
         revoked); ratios {plan:.2}, {allied:.2}",
        4 * n
    );
    // The renewed node, whose last NodeCert op1 and op2 vouched for; the
    // others had op2's word alone.
    assert!(s_revoked == 1 && l_revoked == 1, "{s_revoked} {l_revoked}");
    // Every renewal and the endorsements that keep it outside the quota.
    let n = usize::try_from(n).unwrap();
    assert!(s_kept >= 3 * n && l_kept >= 12 * n, "{s_kept} {l_kept}");
    assert!(
        plan < 8.0,
        "four times the renewals took {plan:.1} times as long a plan: {sp:?} against {lp:?}"
    );
    assert!(
        allied < 8.0,
        "four times the renewals took {allied:.1} times as long to judge: {sa:?} against {la:?}"
    );
    // Freed within the turn, so no other test times while they are.
    drop((small, large));
}
