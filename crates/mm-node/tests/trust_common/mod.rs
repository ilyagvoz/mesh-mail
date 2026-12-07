//! Shared by the node's trust tests: stories on mm-admission's test mesh.

#![allow(dead_code)]

use crate::common::{DAY, Mesh, SYNCED, T0, hlc};
use mm_admission::ids::Kid;
use mm_admission::mint::{self, Chain};
use mm_admission::object::{Revocation, SignedObject, SuspensionVote, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::root::ThresholdRoot;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::TrustSet;

/// 60 days on: the story's suspension vote is past its own §9.1 liveness
/// (hlc + 44 d), so only the keep rule for chain links keeps it.
pub const TAU: u64 = T0 + 60 * DAY;
/// Far past every pin window.
pub const FAR: u64 = T0 + 2000 * DAY;

/// op3 revokes its node n3 (rule K: op3 signed n3's NodeCert, which the
/// root endorsed).
pub fn revoke_n3(m: &mut Mesh) -> SignedObject {
    revoke_by(m, "op3", "n3")
}

/// Operator `op` revokes node `node` (misbehaviour, effective a day
/// before T0), next in `op`'s chain.
pub fn revoke_by(m: &mut Mesh, op: &str, node: &str) -> SignedObject {
    let n3 = m.nodes[node].key.kid();
    let o = m.ops.get_mut(op).unwrap();
    let at = hlc(T0 - DAY).max(o.chain.last_hlc + 1);
    mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: n3,
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0 - DAY,
            last_good: None,
            evidence: vec![],
        },
        at,
    )
    .unwrap()
}

/// The story of mm-admission's chain_links tests: op3 revokes n4 (rule K),
/// casts a vote and endorses n5's NodeCert, and retires its key with
/// `last_good` = that endorsement.
pub struct Story {
    pub m: Mesh,
    pub n4: SigningKey,
    pub rev: SignedObject,
    pub vote: SignedObject,
    pub end: SignedObject,
    pub all: Vec<SignedObject>,
}

pub fn story(seed: u64) -> Story {
    let mut m = Mesh::new(seed);
    let n4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let at = hlc(T0);
    let moved = {
        let o = m.ops.get_mut("op3").unwrap();
        let req = mint::join_request(&n4, &m.mesh, &o.key.kid(), "n4", &mut m.rng);
        mint::node_cert(
            &o.key,
            &mut o.chain,
            m.mesh,
            &req,
            "op3",
            3,
            (T0 - DAY, T0 + 300 * DAY),
            None,
            at,
        )
        .unwrap()
    };
    let e1 = m.endorse("op1", &moved, at + 1);
    let e2 = m.endorse("op2", &moved, at + 2);
    let op4_kid = m.ops["op4"].key.kid();
    let o = m.ops.get_mut("op3").unwrap();
    let rev = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: n4.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        at + 3,
    )
    .unwrap();
    let vote = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        SuspensionVote {
            subject: op4_kid,
            subject_kind: revoke::OPERATOR,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        at + 4,
    )
    .unwrap();
    let n5 = SigningKey::generate(&mut m.rng);
    let n5_cert = m.cert_for(&n5, "n5", "op1", (T0, T0 + 300 * DAY), at + 5);
    let e5 = m.endorse("op3", &n5_cert, at + 6);
    let op3 = m.ops["op3"].key.kid();
    let o = m.ops.get_mut("op3").unwrap();
    let end = mint::revoke_chained(
        &o.key,
        &mut o.chain,
        m.mesh,
        Revocation {
            subject: op3,
            subject_kind: revoke::OPERATOR,
            reason: revoke::RETIRED,
            effective: T0 + DAY,
            last_good: Some(e5.oid()),
            evidence: vec![],
        },
        hlc(T0 + DAY),
    )
    .unwrap();
    let all = vec![
        moved,
        e1,
        e2,
        rev.clone(),
        vote.clone(),
        n5_cert,
        e5,
        end.clone(),
    ];
    Story {
        m,
        n4,
        rev,
        vote,
        end,
        all,
    }
}

/// n1 to n4's objects, then the story's, apart from `skip`.
pub fn store(s: &Story, skip: &[&SignedObject]) -> TrustSet {
    let mut t = s.m.trust(&["n1", "n2", "n3", "n4"]);
    for o in &s.all {
        if skip.iter().any(|k| k.oid() == o.oid()) {
            continue;
        }
        assert!(t.insert(o.clone()).unwrap().is_stored(), "{o:?}");
    }
    t
}

/// The root key changes, and the new root revokes an operator: the story
/// of the review of pull request #31.
pub struct Rotated {
    pub m: Mesh,
    /// n1 to n4's objects, then op1's statement `good`, v's NodeCert and
    /// its endorsements by op1 and op2, the new Charter and the new root's
    /// Revocation of op1, stored in that order.
    pub set: TrustSet,
    /// op4's node, endorsed by op1 and op2 (quorum 2) after `good`.
    pub v: Kid,
    /// The Charter that changes the root key.
    pub charter: SignedObject,
    /// The new root's Revocation of op1 with `last_good` = `good`: op1's
    /// endorsement of v no longer counts, so v is not allied.
    pub root_rev: SignedObject,
}

/// Mesh time at which v is judged: after the Revocation took effect.
pub const AFTER_ROTATION: u64 = T0 + 20 * DAY;

pub fn rotated_root(seed: u64) -> Rotated {
    let mut m = Mesh::new(seed);
    let mesh = m.mesh;
    let n1 = m.nodes["n1"].cert.clone();
    let good = m.endorse("op1", &n1, hlc(T0));
    let vkey = SigningKey::generate(&mut m.rng);
    let v = vkey.kid();
    let vcert = m.cert_for(&vkey, "v", "op4", (T0 - DAY, T0 + 300 * DAY), hlc(T0) + 10);
    let e1 = m.endorse("op1", &vcert, hlc(T0) + 11);
    let e2 = m.endorse("op2", &vcert, hlc(T0) + 12);
    let new_root = ThresholdRoot::dkg(5, 3, &mut SeededRng::new(seed ^ 0x5a5a)).unwrap();
    let old = m.root.signer(&[1, 2, 3]).unwrap();
    let charter = mint::next_charter(
        &old,
        &mut m.root_chain,
        mesh,
        &m.genesis,
        Some(new_root.public_key().to_bytes()),
        None,
        hlc(T0 + 10 * DAY),
    )
    .unwrap();
    let op1 = m.ops["op1"].key.kid();
    let root_rev = mint::revoke_chained(
        &new_root.signer(&[1, 2, 3]).unwrap(),
        &mut Chain::new(),
        mesh,
        Revocation {
            subject: op1,
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0 + 10 * DAY,
            last_good: Some(good.oid()),
            evidence: vec![],
        },
        hlc(T0 + 10 * DAY) + 1,
    )
    .unwrap();
    let mut set = m.trust(&["n1", "n2", "n3", "n4"]);
    for o in [&good, &vcert, &e1, &e2] {
        assert!(set.insert(o.clone()).unwrap().is_stored(), "{o:?}");
    }
    assert!(set.judge(T0 + 2 * DAY, SYNCED).node(&v).is_allied());
    assert!(set.insert(charter.clone()).unwrap().is_stored());
    assert!(set.insert(root_rev.clone()).unwrap().is_stored());
    assert!(!set.judge(AFTER_ROTATION, SYNCED).node(&v).is_allied());
    Rotated {
        m,
        set,
        v,
        charter,
        root_rev,
    }
}

/// A NodeCert by a fresh key, long expired and the lowest of its own
/// chain: something the pruner drops at any time after T0.
pub fn expired_junk(m: &mut Mesh) -> SignedObject {
    let k = SigningKey::generate(&mut m.rng);
    let nk = SigningKey::generate(&mut m.rng);
    let req = mint::join_request(&nk, &m.mesh, &k.kid(), "junk", &mut m.rng);
    mint::node_cert(
        &k,
        &mut Chain::new(),
        m.mesh,
        &req,
        "junk",
        3,
        (T0 - 500 * DAY, T0 - 400 * DAY),
        None,
        hlc(T0 - 500 * DAY),
    )
    .unwrap()
}

/// A temporary folder for a test's stores: in `/dev/shm` (memory) where
/// it exists, else the system's. The stores sync every write to disk
/// (`synchronous = FULL`), and on a CI disk those syncs took most of the
/// time of the tests that write thousands of rows; no test here checks
/// that a write survives a power cut, so memory serves them alike.
pub fn tempdir() -> tempfile::TempDir {
    let shm = std::path::Path::new("/dev/shm");
    if shm.is_dir()
        && let Ok(dir) = tempfile::tempdir_in(shm)
    {
        return dir;
    }
    tempfile::tempdir().unwrap()
}
