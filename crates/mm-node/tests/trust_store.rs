//! The node's trust store (design §9.1, §9.2; v1.4 rows 23 and 33): kit
//! key 9's hold kept across restarts and ended only by a trust sync that
//! brought the subjects' Revocations, the pruner keeping what
//! `kept_links` names, chain links fetched link by link with an alert when
//! no peer holds one, chain alerts surfaced, kit export, and the
//! StateDelta, GetObjects and PutObjects answers.
//!
//! The mesh is mm-admission's test mesh (design §19.3): a 3-of-5 root,
//! operators op1 to op3 certified, n1 to n3 endorsed by the root, and n4
//! (op4's) endorsed by op1 and op2.

#[path = "../../mm-admission/tests/common/mod.rs"]
mod common;
mod trust_common;

use std::collections::BTreeSet;

use common::{DAY, Mesh, SYNCED, T0, hlc};
use mm_admission::ids::{Kid, Oid};
use mm_admission::mint::{self, Chain};
use mm_admission::object::{ObjectType, Revocation, SignedObject, revoke};
use mm_admission::sig::Signer;
use mm_admission::trust::{
    ClockState, HELD_BACK, MAX_PENDING_REVOCATIONS_PER_PEER, NodeStatus, Source, TrustSet,
};
use mm_net::cbor::Value;
use mm_net::rpc::{Request, status};
use mm_node::trust::{self, NodeTrust, class};
use trust_common::{AFTER_ROTATION, FAR, TAU, expired_junk, revoke_n3, rotated_root, store, story};

fn held_back(st: &NodeStatus) -> bool {
    *st == NodeStatus::NotAllied(HELD_BACK)
}

/// n4's kit whose key 7 left n3's group out, naming n3 in key 9 (as a
/// maker over key 7's bound would).
fn kit_withholding_n3(m: &Mesh) -> TrustSet {
    let mut kit = m.kit_for("n4", &["n1", "n2", "n3"]);
    kit.withheld = vec![m.nodes["n3"].key.kid()];
    kit.trust_set().unwrap()
}

// ---------------------------------------------------------------------------
// Kit key 9's hold (row 33 (c)).
// ---------------------------------------------------------------------------

/// The hold is no stored object: a node restarted from its store, with no
/// kit, must still hold back what its kit named.
#[test]
fn key9_hold_survives_a_restart_from_the_store() {
    let m = Mesh::new(23_901);
    let n3 = m.nodes["n3"].key.kid();
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), kit_withholding_n3(&m)).unwrap();
    assert_eq!(nt.withheld(), vec![n3]);
    assert!(held_back(&nt.read().judge(T0, SYNCED).node(&n3)));
    drop(nt);
    // Restarted from what it stored, with a trust set that holds nothing
    // back: the store's hold counts.
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert_eq!(nt.withheld(), vec![n3]);
    // And is alerted at once, before any sync.
    assert_eq!(nt.alerts().withheld, vec![n3]);
    let st = nt.read().judge(T0, SYNCED).node(&n3);
    assert!(held_back(&st), "{st:?}");
    // Everything it stored came back.
    assert!(
        nt.read()
            .judge(T0, SYNCED)
            .node(&m.nodes["n1"].key.kid())
            .is_allied()
    );
    // Another mesh's trust set does not open this store.
    let other = Mesh::new(23_902);
    assert!(matches!(
        NodeTrust::open(dir.path(), other.genesis_trust()),
        Err(mm_node::TrustError::WrongMesh)
    ));
}

/// A complete sync with a peer that does not hold n3's Revocation (another
/// joiner, say) ends nothing; one that brought it ends the hold, and the
/// end is kept on disk too.
#[test]
fn key9_hold_ends_only_after_a_sync_that_brought_the_revocation() {
    let mut m = Mesh::new(23_903);
    let n3 = m.nodes["n3"].key.kid();
    let rev = revoke_n3(&mut m);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), kit_withholding_n3(&m)).unwrap();
    // A sync that brought nothing of n3's.
    assert!(!nt.end_hold_after_sync(&[]).unwrap());
    assert_eq!(nt.withheld(), vec![n3]);
    assert_eq!(nt.alerts().withheld, vec![n3]);
    assert!(held_back(&nt.read().judge(T0, SYNCED).node(&n3)));
    // A sync that brought op3's Revocation of n3.
    let stored = nt
        .insert_from(rev.clone(), Source::Peer(m.nodes["n1"].key.kid()))
        .unwrap();
    assert_eq!(stored, vec![rev.oid()]);
    assert!(nt.end_hold_after_sync(&stored).unwrap());
    assert!(nt.withheld().is_empty());
    assert!(nt.alerts().withheld.is_empty());
    assert_eq!(nt.read().judge(T0, SYNCED).node(&n3), NodeStatus::Revoked);
    drop(nt);
    // Restarted, even from n4's kit again: the hold stays ended, and n3
    // stays revoked.
    let nt = NodeTrust::open(dir.path(), kit_withholding_n3(&m)).unwrap();
    assert!(nt.withheld().is_empty());
    assert_eq!(nt.read().judge(T0, SYNCED).node(&n3), NodeStatus::Revoked);
}

/// The hold ends per subject: one whose Revocation came is released, one
/// whose did not stays held back.
#[test]
fn key9_hold_ends_per_subject() {
    let mut m = Mesh::new(23_904);
    let n2 = m.nodes["n2"].key.kid();
    let n3 = m.nodes["n3"].key.kid();
    let rev = revoke_n3(&mut m);
    let mut kit = m.kit_for("n4", &["n1", "n2", "n3"]);
    kit.withheld = vec![n2, n3];
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), kit.trust_set().unwrap()).unwrap();
    let stored = nt.insert(rev).unwrap();
    assert!(nt.end_hold_after_sync(&stored).unwrap());
    assert_eq!(nt.withheld(), vec![n2]);
    assert!(held_back(&nt.read().judge(T0, SYNCED).node(&n2)));
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert_eq!(nt.withheld(), vec![n2]);
}

// ---------------------------------------------------------------------------
// Kit export (§6.7, row 33 (c)).
// ---------------------------------------------------------------------------

/// A node's export carries what it holds in key 7 and names in key 9 what
/// it still holds back itself, so the joiner holds it back too.
#[test]
fn kit_export_fills_key7_and_names_the_makers_own_hold_in_key9() {
    let mut m = Mesh::new(23_905);
    let n3 = m.nodes["n3"].key.kid();
    let rev = revoke_n3(&mut m);
    let dir = trust_common::tempdir();
    // The maker: a genesis node that holds n3's revocation and still
    // holds back n2 under its own kit's key 9.
    let n2 = m.nodes["n2"].key.kid();
    let mut start = m.genesis_trust();
    start.hold_withheld(&[n2]);
    let nt = NodeTrust::open(dir.path(), start).unwrap();
    nt.insert(rev.clone()).unwrap();
    let mut kit = m.kit_for("n4", &["n1"]);
    nt.export_kit(&mut kit).unwrap();
    assert!(kit.revocations.iter().any(|o| o.oid() == rev.oid()));
    assert_eq!(kit.withheld, vec![n2]);
    // The joiner built from it: n3 revoked, n2 held back.
    let j = kit.trust_set().unwrap();
    assert_eq!(j.judge(T0, SYNCED).node(&n3), NodeStatus::Revoked);
    assert_eq!(j.withheld(), vec![n2]);
    assert!(!j.judge(T0, SYNCED).node(&n2).is_allied());
}

/// The kit's own provenance needs more than key 7's bound: the export
/// fails and names the key, so the operator can ask the root to revoke it
/// (which shrinks its group to the root's own).
#[test]
fn kit_export_surfaces_kit_too_large() {
    let mut m = Mesh::new(23_913);
    let op2 = m.ops["op2"].key.kid();
    let n2_cert = m.nodes["n2"].cert.oid();
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    // op2 retires its key; a thief of it then signs 900 Revocations of it,
    // each on op2's chain with the most `evidence` allowed (16 oids, row
    // 35 (d)): about 0.9 MiB.
    let mesh = m.mesh;
    let o = m.ops.get_mut("op2").unwrap();
    let mut own = |last_good: Oid, at: u64, evidence: Vec<Oid>| {
        mint::revoke_chained(
            &o.key,
            &mut o.chain,
            mesh,
            Revocation {
                subject: op2,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(last_good),
                evidence,
            },
            at,
        )
        .unwrap()
    };
    nt.insert(own(n2_cert, hlc(T0 + DAY), vec![])).unwrap();
    for i in 0..900u64 {
        let evidence = (0..16u32)
            .map(|k| {
                let mut o = [k as u8; 32];
                o[1..9].copy_from_slice(&i.to_be_bytes());
                Oid(o)
            })
            .collect();
        nt.insert(own(n2_cert, hlc(T0 + 2 * DAY) + i, evidence))
            .unwrap();
    }
    // A kit for n3 with contact n2 relies on op2's group.
    let mut kit = m.kit_for("n3", &["n2"]);
    match nt.export_kit(&mut kit) {
        Err(mm_admission::Error::KitTooLarge { subject, .. }) => assert_eq!(subject, op2),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Chain links (rows 23, 27 (c), 33 (d)), on the chain_links story.
// ---------------------------------------------------------------------------

/// A peer that answers GetObjects from its trust set, counting the asks.
struct Peer {
    set: TrustSet,
    asks: std::sync::Mutex<Vec<Vec<Oid>>>,
    /// Sent along with every answer, unasked.
    extra: Vec<SignedObject>,
}

impl Peer {
    fn new(set: TrustSet) -> Self {
        Self {
            set,
            asks: Default::default(),
            extra: Vec::new(),
        }
    }

    fn answer(&self, ids: Vec<Oid>) -> Option<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = ids
            .iter()
            .filter_map(|o| self.set.get(o))
            .map(|s| s.obj.encode())
            .collect();
        out.extend(self.extra.iter().map(SignedObject::encode));
        self.asks.lock().unwrap().push(ids);
        Some(out)
    }
}

async fn fetch(nt: &NodeTrust, peers: &[(Kid, &Peer)]) -> Vec<Oid> {
    nt.fetch_missing_links(TAU, peers, |p: &&Peer, ids| {
        let r = p.answer(ids);
        async move { r }
    })
    .await
}

fn kid_of(name: &str, m: &Mesh) -> Kid {
    m.nodes[name].key.kid()
}

/// Two links missing: the walk names only the vote until it is stored, so
/// the node asks again at once and gets op3's revocation of n4 next. A
/// peer without them is passed over, and nothing unasked is stored.
#[tokio::test]
async fn missing_links_are_fetched_one_after_the_other() {
    let mut s = story(23_906);
    let full = Peer::new(store(&s, &[]));
    let mut empty = Peer::new(store(&s, &[&s.vote, &s.rev]));
    // An unasked object rides along: never stored by a fetch.
    let stray = revoke_n3(&mut s.m);
    empty.extra = vec![stray.clone()];
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), store(&s, &[&s.vote, &s.rev])).unwrap();
    assert_eq!(nt.read().missing_links(TAU), vec![s.vote.oid()]);
    let peers = [(kid_of("n2", &s.m), &empty), (kid_of("n1", &s.m), &full)];
    let stored: BTreeSet<Oid> = fetch(&nt, &peers).await.into_iter().collect();
    assert_eq!(stored, BTreeSet::from([s.vote.oid(), s.rev.oid()]));
    assert!(!nt.contains(&stray.oid()));
    assert!(nt.read().missing_links(TAU).is_empty());
    assert_eq!(
        nt.read().judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
    assert!(nt.alerts().missing_links.is_empty());
    // One round per link.
    let asks = full.asks.lock().unwrap().clone();
    assert_eq!(asks, vec![vec![s.vote.oid()], vec![s.rev.oid()]]);
    // Kept on disk: a restart still has them.
    drop(nt);
    let nt = NodeTrust::open(dir.path(), s.m.genesis_trust()).unwrap();
    assert!(nt.contains(&s.vote.oid()) && nt.contains(&s.rev.oid()));
}

/// No Ready peer holds the link: an alert with its evidence (the revoked
/// key, its `last_good`, what the gap leaves undecided), cleared once a
/// peer that holds it is asked.
#[tokio::test]
async fn a_link_no_peer_holds_raises_an_alert_with_its_evidence() {
    let s = story(23_907);
    let full = Peer::new(store(&s, &[]));
    let lacking = Peer::new(store(&s, &[&s.vote]));
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), store(&s, &[&s.vote])).unwrap();
    let n4 = s.n4.kid();
    assert!(held_back(&nt.read().judge(TAU, SYNCED).node(&n4)));
    // No peer at all, then only one without it.
    assert!(fetch(&nt, &[]).await.is_empty());
    let a = nt.alerts();
    assert_eq!(a.missing_links.len(), 1, "{a:?}");
    assert!(
        fetch(&nt, &[(kid_of("n2", &s.m), &lacking)])
            .await
            .is_empty()
    );
    let a = nt.alerts().missing_links;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].oid, s.vote.oid());
    assert_eq!(a[0].key, s.m.ops["op3"].key.kid());
    assert!(a[0].undecided.contains(&s.rev.oid()));
    // The alert leaves out who vouches for the key, which is no evidence.
    let mut details = nt.read().missing_link_details(TAU);
    assert_eq!(details[0].vouchers, vec![a[0].key]);
    details[0].vouchers.clear();
    assert_eq!(a, details);
    // Still held back, never allied again.
    assert!(held_back(&nt.read().judge(TAU, SYNCED).node(&n4)));
    assert_eq!(
        fetch(&nt, &[(kid_of("n1", &s.m), &full)]).await,
        vec![s.vote.oid()]
    );
    assert!(nt.alerts().missing_links.is_empty());
    assert_eq!(nt.read().judge(TAU, SYNCED).node(&n4), NodeStatus::Revoked);
}

/// Row 33 (d): a dispute between op3's own Revocations, which no fetch
/// settles, is surfaced as a chain alert.
#[test]
fn chain_alerts_are_surfaced() {
    let s = story(23_908);
    let op3 = &s.m.ops["op3"].key;
    // A thief of op3's retired key revokes it again with an early
    // `last_good`: n3's NodeCert, op3's first statement. It signs beside
    // the retirement, on a branch from the statement below it: one above
    // the retirement, on its branch, would decide nothing (row 40 (b)).
    let end = mm_admission::object::Statement::parse(s.end.clone(), Some(&s.m.mesh)).unwrap();
    let at = end.header.chain.unwrap();
    let mut after = Chain {
        next: at.cseq,
        head: at.cprev,
        last_hlc: hlc(T0 + DAY),
        ..Chain::new()
    };
    let thief = mint::revoke_chained(
        op3,
        &mut after,
        s.m.mesh,
        Revocation {
            subject: op3.kid(),
            subject_kind: revoke::OPERATOR,
            reason: revoke::COMPROMISE,
            effective: T0 - 2 * DAY,
            last_good: Some(s.m.nodes["n3"].cert.oid()),
            evidence: vec![],
        },
        hlc(T0 + 2 * DAY),
    )
    .unwrap();
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), store(&s, &[])).unwrap();
    nt.refresh_chain_alerts(TAU);
    assert!(nt.alerts().chain_alerts.is_empty());
    nt.insert(thief.clone()).unwrap();
    nt.refresh_chain_alerts(TAU);
    let a = nt.alerts().chain_alerts;
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(a[0].key, op3.kid());
    assert!(a[0].evidence.contains(&thief.oid()));
    assert!(a[0].undecided.contains(&s.rev.oid()));
    assert_eq!(a, nt.read().chain_alerts(TAU));
}

// ---------------------------------------------------------------------------
// The §9.1 pruner.
// ---------------------------------------------------------------------------

/// What the node holds of the trust class, genesis aside.
fn trust_oids(t: &TrustSet, genesis: &Oid) -> BTreeSet<Oid> {
    t.objects()
        .into_iter()
        .filter(|o| o.object_type().is_trust_class() && o.oid() != *genesis)
        .map(SignedObject::oid)
        .collect()
}

/// At τ = 60 days the vote is past its own liveness but kept as a link of
/// op3's chain, so n4 stays revoked after pruning; far on, the pruner
/// deletes exactly what `kept_links` leaves out, and the deletions last.
#[test]
fn the_pruner_keeps_what_kept_links_names_and_deletes_the_rest() {
    let s = story(23_909);
    let genesis = s.m.genesis.oid();
    let dir = trust_common::tempdir();
    let mut start = store(&s, &[]);
    start.hold_withheld(&[s.m.nodes["n2"].key.kid()]);
    let nt = NodeTrust::open(dir.path(), start).unwrap();
    let before = trust_oids(&nt.read(), &genesis);
    nt.prune(TAU).unwrap();
    assert!(nt.contains(&s.vote.oid()));
    assert_eq!(
        nt.read().judge(TAU, SYNCED).node(&s.n4.kid()),
        NodeStatus::Revoked
    );
    assert!(nt.read().missing_links(TAU).is_empty());
    let kept: BTreeSet<Oid> = nt.read().kept_links(FAR).into_iter().collect();
    let gone: BTreeSet<Oid> = before.difference(&kept).copied().collect();
    assert!(!gone.is_empty(), "the story has nothing to prune far on");
    let n = nt.prune(FAR).unwrap();
    assert!(n > 0);
    let after = trust_oids(&nt.read(), &genesis);
    let want: BTreeSet<Oid> = before.intersection(&kept).copied().collect();
    assert_eq!(after, want);
    // NodeKeys and PeerRecords are pruned by their own rows (row 35): far
    // on, no NodeKeys is live, and only the PeerRecords of nodes whose
    // NodeCert is still kept stay.
    let rows = log_rows(dir.path());
    let kept_all: BTreeSet<Oid> = nt.read().kept_objects(FAR).into_iter().collect();
    let of = |t: ObjectType| rows.iter().filter(move |(.., c)| *c == t.code());
    assert_eq!(of(ObjectType::NodeKeys).count(), 0);
    assert!(of(ObjectType::PeerRecord).count() < 4);
    assert!(of(ObjectType::PeerRecord).all(|(o, ..)| kept_all.contains(o)));
    // Rebuilt with the same hold.
    assert_eq!(nt.withheld(), vec![s.m.nodes["n2"].key.kid()]);
    drop(nt);
    let nt = NodeTrust::open(dir.path(), s.m.genesis_trust()).unwrap();
    assert_eq!(trust_oids(&nt.read(), &genesis), want);
    // A pruned object is no longer served either.
    let one = gone.iter().next().unwrap();
    assert!(nt.get_objects(&[*one], 1 << 20).is_empty());
}

// ---------------------------------------------------------------------------
// The wire: StateDelta, GetObjects and PutObjects (§8.5, §9.2).
// ---------------------------------------------------------------------------

#[test]
fn state_delta_pages_the_log_in_order_by_class() {
    let s = story(23_910);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), store(&s, &[])).unwrap();
    let all: Vec<Vec<u8>> = nt.read().objects().iter().map(|o| o.encode()).collect();
    // Small pages, all classes: every object exactly once.
    let mut got = Vec::new();
    let mut since = None;
    let mut pages = 0;
    loop {
        let d = nt.delta(since, class::ALL, 600);
        pages += 1;
        assert!(!d.objects.is_empty() || !d.more);
        got.extend(d.objects);
        since = Some(d.upto);
        if !d.more {
            break;
        }
    }
    assert!(pages > 3);
    let mut a = all.clone();
    let mut g = got.clone();
    a.sort();
    g.sort();
    assert_eq!(a, g);
    // Nothing new after the end.
    assert!(nt.delta(since, class::ALL, 600).objects.is_empty());
    // Another log's position means from the start.
    let d = nt.delta(Some(([9; 8], 1_000)), class::ALL, 1 << 20);
    assert_eq!(d.objects.len(), all.len());
    // Only the directory class: the NodeKeys.
    let d = nt.delta(None, class::DIRECTORY, 1 << 20);
    assert_eq!(d.objects.len(), 4);
    // A new object comes after the bookmark.
    let mut m = s.m;
    let rev = revoke_n3(&mut m);
    nt.insert(rev.clone()).unwrap();
    let d = nt.delta(since, class::ALL, 1 << 20);
    assert_eq!(d.objects, vec![rev.encode()]);
}

#[test]
fn get_and_put_objects_answer_on_the_wire() {
    let mut s = story(23_911);
    let peer = kid_of("n1", &s.m);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), store(&s, &[&s.vote])).unwrap();
    // GetObjects: what is held, in the order asked; salted ids refused.
    let r = nt
        .serve(
            peer,
            &trust::get_request(&[s.rev.oid(), s.vote.oid()]),
            1 << 14,
        )
        .unwrap();
    assert_eq!(
        trust::parse_objects(&r.response),
        Some(vec![s.rev.encode()])
    );
    let salted = Request::new(
        trust::op::GET_OBJECTS,
        Value::map([(0, Value::Array(vec![])), (1, Value::Bool(true))]),
    );
    assert_eq!(
        nt.serve(peer, &salted, 1 << 14).unwrap().response.status,
        status::BAD_REQUEST
    );
    // PutObjects: stored, duplicate, invalid.
    let mut bad = s.vote.encode();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let rev3 = revoke_n3(&mut s.m);
    let put = trust::put_request(&[bad, s.vote.encode(), s.rev.encode(), rev3.encode()]);
    let served = nt.serve(peer, &put, 1 << 14).unwrap();
    let results: Vec<u64> = served
        .response
        .body
        .get(0)
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert_eq!(
        results,
        vec![
            status::INVALID_SIGNATURE,
            status::OK,
            status::DUPLICATE,
            status::OK
        ]
    );
    assert_eq!(served.stored, vec![s.vote.oid(), rev3.oid()]);
    // StateDelta through `serve`, parsed as a client would.
    let r = nt
        .serve(
            peer,
            &trust::delta_request(None, class::TRUST, 1 << 20),
            1 << 20,
        )
        .unwrap();
    let d = trust::parse_delta(&r.response).unwrap();
    assert!(!d.more);
    assert_eq!(d.upto.0, nt.log_epoch());
    assert!(d.objects.contains(&rev3.encode()));
    // Any other operation is not this module's.
    assert!(
        nt.serve(peer, &Request::new(6, Value::Null), 1 << 14)
            .is_none()
    );
}

/// An object whose signer is not known yet waits, on disk too, and is
/// stored when its signer arrives, even after a restart.
#[test]
fn a_waiting_revocation_survives_a_restart() {
    let mut m = Mesh::new(23_912);
    let rev = revoke_n3(&mut m);
    // A trust set without the OperatorCerts: op3's signature cannot be
    // checked yet.
    let t = TrustSet::new(m.genesis.clone()).unwrap();
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), t).unwrap();
    assert!(nt.insert(rev.clone()).unwrap().is_empty());
    assert!(!nt.contains(&rev.oid()));
    drop(nt);
    let nt = NodeTrust::open(dir.path(), TrustSet::new(m.genesis.clone()).unwrap()).unwrap();
    // It waits for op3's OperatorCert and for n3's NodeCert (rule K).
    let mut stored = Vec::new();
    for o in m.trust(&["n3"]).objects() {
        stored.extend(nt.insert(o.clone()).unwrap());
    }
    assert!(stored.contains(&rev.oid()), "{stored:?}");
    drop(nt);
    let nt = NodeTrust::open(dir.path(), TrustSet::new(m.genesis.clone()).unwrap()).unwrap();
    assert!(nt.contains(&rev.oid()));
}

// ---------------------------------------------------------------------------
// The log's order and its reload (review of pull request #31).
// ---------------------------------------------------------------------------

/// The oid and `seq` of every log row, in `seq` order, read from the
/// store's own file.
fn log_rows(dir: &std::path::Path) -> Vec<(Oid, i64, u16)> {
    let conn = rusqlite::Connection::open(dir.join("trust.db")).unwrap();
    let mut q = conn
        .prepare("SELECT oid, seq, t FROM log ORDER BY seq")
        .unwrap();
    q.query_map([], |r| {
        let b: Vec<u8> = r.get(0)?;
        Ok((Oid(b.try_into().unwrap()), r.get(1)?, r.get(2)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

fn position(rows: &[(Oid, i64, u16)], oid: &Oid) -> usize {
    rows.iter().position(|(o, ..)| o == oid).unwrap()
}

/// v is cut out by the new root's Revocation of op1. A restart from the
/// store's own files keeps that Revocation, so v stays out, however often
/// the store is reopened.
#[test]
fn a_restart_keeps_the_new_roots_revocation_and_v_out() {
    let r = rotated_root(31_101);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), r.set).unwrap();
    assert!(
        !nt.read()
            .judge(AFTER_ROTATION, SYNCED)
            .node(&r.v)
            .is_allied()
    );
    drop(nt);
    for _ in 0..2 {
        let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
        assert!(
            nt.contains(&r.root_rev.oid()),
            "the root's Revocation was lost"
        );
        let st = nt.read().judge(AFTER_ROTATION, SYNCED).node(&r.v);
        assert!(!st.is_allied(), "{st:?}");
    }
}

/// The pruner rebuilds the set from the log as a restart does: its first
/// pass keeps the new root's Revocation too, and so does a restart after it.
#[test]
fn the_first_prune_keeps_the_new_roots_revocation() {
    let mut r = rotated_root(31_102);
    let junk = expired_junk(&mut r.m);
    assert!(r.set.insert(junk.clone()).unwrap().is_stored());
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), r.set).unwrap();
    assert!(nt.prune(AFTER_ROTATION).unwrap() > 0);
    assert!(!nt.contains(&junk.oid()));
    assert!(nt.contains(&r.root_rev.oid()), "the prune lost it");
    assert!(
        !nt.read()
            .judge(AFTER_ROTATION, SYNCED)
            .node(&r.v)
            .is_allied()
    );
    drop(nt);
    let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
    assert!(nt.contains(&r.root_rev.oid()));
    assert!(!nt.contains(&junk.oid()));
    assert!(
        !nt.read()
            .judge(AFTER_ROTATION, SYNCED)
            .node(&r.v)
            .is_allied()
    );
}

/// The founded log is in the order the set stored its objects, so the
/// Charter comes before the Revocation that rests on it, and a node that
/// lags behind the new Charter, pulling the log in order, stores both.
#[test]
fn the_log_serves_each_object_after_what_it_rests_on() {
    let r = rotated_root(31_103);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), r.set).unwrap();
    let stored: Vec<Vec<u8>> = nt
        .read()
        .stored_objects()
        .into_iter()
        .map(SignedObject::encode)
        .collect();
    let d = nt.delta(None, class::ALL, 1 << 22);
    assert_eq!(d.objects, stored);
    let pos = |o: &SignedObject| d.objects.iter().position(|b| *b == o.encode()).unwrap();
    assert!(pos(&r.charter) < pos(&r.root_rev));
    let lagging = Mesh::new(31_103);
    let mut lag = lagging.trust(&["n1", "n2", "n3", "n4"]);
    let from = Source::Peer(lagging.nodes["n2"].key.kid());
    for b in &d.objects {
        let _ = lag.insert_bytes(b, from);
    }
    assert!(lag.contains(&r.charter.oid()));
    assert!(
        lag.contains(&r.root_rev.oid()),
        "the lagging node refused it"
    );
    assert!(!lag.judge(AFTER_ROTATION, SYNCED).node(&r.v).is_allied());
}

/// A log whose rows are out of order (an older store's, say) still loads
/// whole: the reload tries what it refused again until nothing more is
/// stored. It then writes the log back in storage order, so peers pulling
/// it meet the Charter first.
#[test]
fn a_log_out_of_order_still_loads_and_is_written_back_in_order() {
    let r = rotated_root(31_104);
    let dir = trust_common::tempdir();
    drop(NodeTrust::open(dir.path(), r.set).unwrap());
    // Move the Charter's row to the end, behind the Revocation.
    {
        let conn = rusqlite::Connection::open(dir.path().join("trust.db")).unwrap();
        let c = r.charter.oid().0.to_vec();
        let (t, bytes): (i64, Vec<u8>) = conn
            .query_row("SELECT t, bytes FROM log WHERE oid = ?1", [&c], |q| {
                Ok((q.get(0)?, q.get(1)?))
            })
            .unwrap();
        conn.execute("DELETE FROM log WHERE oid = ?1", [&c])
            .unwrap();
        conn.execute(
            "INSERT INTO log (oid, t, bytes) VALUES (?1, ?2, ?3)",
            rusqlite::params![c, t, bytes],
        )
        .unwrap();
    }
    let rows = log_rows(dir.path());
    assert!(position(&rows, &r.root_rev.oid()) < position(&rows, &r.charter.oid()));
    let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
    assert!(
        nt.contains(&r.root_rev.oid()),
        "the reload refused it for good"
    );
    assert!(
        !nt.read()
            .judge(AFTER_ROTATION, SYNCED)
            .node(&r.v)
            .is_allied()
    );
    let rows = log_rows(dir.path());
    assert!(position(&rows, &r.charter.oid()) < position(&rows, &r.root_rev.oid()));
    let d = nt.delta(None, class::ALL, 1 << 22);
    let pos = |o: &SignedObject| d.objects.iter().position(|b| *b == o.encode()).unwrap();
    assert!(pos(&r.charter) < pos(&r.root_rev));
    drop(nt);
    let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
    assert!(nt.contains(&r.root_rev.oid()));
}

/// A row a reload refuses for good (what it rests on is not in the log)
/// is neither held nor served; once what it rests on is stored, it is
/// stored too, acted on, and moved behind it in the log.
#[test]
fn a_row_refused_on_reload_is_stored_once_what_it_rests_on_arrives() {
    let r = rotated_root(31_105);
    let dir = trust_common::tempdir();
    drop(NodeTrust::open(dir.path(), r.set).unwrap());
    {
        let conn = rusqlite::Connection::open(dir.path().join("trust.db")).unwrap();
        conn.execute(
            "DELETE FROM log WHERE oid = ?1",
            [r.charter.oid().0.to_vec()],
        )
        .unwrap();
    }
    let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
    assert!(!nt.contains(&r.root_rev.oid()));
    let d = nt.delta(None, class::ALL, 1 << 22);
    assert!(!d.objects.contains(&r.root_rev.encode()), "served unheld");
    let stored = nt
        .insert_from(r.charter.clone(), Source::Peer(r.m.nodes["n2"].key.kid()))
        .unwrap();
    assert_eq!(stored, vec![r.charter.oid(), r.root_rev.oid()]);
    assert!(
        !nt.read()
            .judge(AFTER_ROTATION, SYNCED)
            .node(&r.v)
            .is_allied()
    );
    let rows = log_rows(dir.path());
    assert!(position(&rows, &r.charter.oid()) < position(&rows, &r.root_rev.oid()));
    drop(nt);
    let nt = NodeTrust::open(dir.path(), r.m.trust(&["n1"])).unwrap();
    assert!(nt.contains(&r.root_rev.oid()));
}

// ---------------------------------------------------------------------------
// Storage a peer controls (review of pull request #31).
// ---------------------------------------------------------------------------

fn record(seq: u64) -> mm_admission::object::PeerRecord {
    mm_admission::object::PeerRecord {
        seq,
        addrs: vec![],
        links: vec![],
        queue: None,
        time: None,
        disc_epoch: 0,
        sw: String::new(),
        elog: None,
    }
}

/// A newer PeerRecord deletes the row of the one it supersedes: 50
/// updates of one node's record leave the log, and what it serves, as it
/// was, through a prune and a restart.
#[test]
fn a_superseded_peer_record_leaves_the_log() {
    let m = Mesh::new(31_106);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let peer_rows = |dir: &std::path::Path| {
        log_rows(dir)
            .iter()
            .filter(|(.., t)| *t == ObjectType::PeerRecord.code())
            .count()
    };
    let rows = peer_rows(dir.path());
    let served = nt.delta(None, class::PEERS, 1 << 22).objects.len();
    assert_eq!(rows, 4);
    let n1 = &m.nodes["n1"].key;
    let mut last = None;
    for seq in 100..150 {
        let pr = mint::peer_record(n1, m.mesh, record(seq), hlc(T0) + seq).unwrap();
        assert!(
            !nt.insert_from(pr.clone(), Source::Local)
                .unwrap()
                .is_empty()
        );
        last = Some(pr);
    }
    let last = last.unwrap();
    assert_eq!(peer_rows(dir.path()), rows);
    assert_eq!(nt.delta(None, class::PEERS, 1 << 22).objects.len(), served);
    nt.prune(T0 + DAY).unwrap();
    assert_eq!(nt.delta(None, class::PEERS, 1 << 22).objects.len(), served);
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert_eq!(peer_rows(dir.path()), rows);
    assert!(nt.contains(&last.oid()));
    assert_eq!(nt.read().peer_record(&n1.kid()).unwrap().seq, 149);
}

/// A Revocation from a key nobody certifies: it waits for ever.
fn waiting(m: &mut Mesh) -> SignedObject {
    let k = mm_admission::sig::SigningKey::generate(&mut m.rng);
    let subject = mm_admission::sig::SigningKey::generate(&mut m.rng).kid();
    mint::revoke_chained(
        &k,
        &mut Chain::new(),
        m.mesh,
        Revocation {
            subject,
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0),
    )
    .unwrap()
}

/// The per-peer bound on waiting revocations (§6.6) still counts after a
/// restart and after a prune: the waiting rows keep their senders.
#[test]
fn the_bound_on_a_peers_waiting_revocations_survives_a_restart_and_a_prune() {
    let mut m = Mesh::new(31_107);
    let peer = m.nodes["n2"].key.kid();
    let other = m.nodes["n3"].key.kid();
    let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
    let junk = expired_junk(&mut m);
    assert!(t.insert(junk).unwrap().is_stored());
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), t).unwrap();
    for _ in 0..MAX_PENDING_REVOCATIONS_PER_PEER {
        let o = waiting(&mut m);
        assert!(nt.insert_from(o, Source::Peer(peer)).unwrap().is_empty());
    }
    assert!(nt.insert_from(waiting(&mut m), Source::Peer(peer)).is_err());
    // Another peer has its own bound; the node's own are not bounded.
    assert!(nt.insert_from(waiting(&mut m), Source::Peer(other)).is_ok());
    assert!(nt.insert_from(waiting(&mut m), Source::Local).is_ok());
    let held = MAX_PENDING_REVOCATIONS_PER_PEER + 2;
    drop(nt);
    let nt = NodeTrust::open(dir.path(), m.genesis_trust()).unwrap();
    assert_eq!(nt.read().pending_len(), held);
    assert!(nt.insert_from(waiting(&mut m), Source::Peer(peer)).is_err());
    assert!(nt.insert_from(waiting(&mut m), Source::Peer(other)).is_ok());
    assert!(nt.prune(T0).unwrap() > 0);
    assert_eq!(nt.read().pending_len(), held + 1);
    assert!(nt.insert_from(waiting(&mut m), Source::Peer(peer)).is_err());
}

// ---------------------------------------------------------------------------
// Kit key 9, the clock state, and the crash windows (review of #31).
// ---------------------------------------------------------------------------

/// Only a Revocation the sync itself served ends the hold: not a lone
/// suspension vote, and not a Revocation the node held before.
#[test]
fn key9_hold_ends_only_on_a_revocation_the_sync_served() {
    let mut m = Mesh::new(31_108);
    let n3 = m.nodes["n3"].key.kid();
    let rev = revoke_n3(&mut m);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), kit_withholding_n3(&m)).unwrap();
    for c in m.op_certs() {
        let _ = nt.insert(c);
    }
    let o = m.ops.get_mut("op1").unwrap();
    let vote = mint::suspension_vote(
        &o.key,
        &mut o.chain,
        m.mesh,
        mm_admission::object::SuspensionVote {
            subject: n3,
            subject_kind: revoke::NODE,
            reason: 2,
            evidence: vec![],
            note: String::new(),
        },
        hlc(T0),
    )
    .unwrap();
    let stored = nt.insert(vote).unwrap();
    assert!(!stored.is_empty());
    // A sync that served one below-quorum vote and no Revocation.
    assert!(!nt.end_hold_after_sync(&stored).unwrap());
    assert!(held_back(&nt.read().judge(T0 + 1000, SYNCED).node(&n3)));
    // A Revocation the node holds, but that this sync did not serve.
    let stored = nt.insert(rev.clone()).unwrap();
    assert_eq!(stored, vec![rev.oid()]);
    assert!(!nt.end_hold_after_sync(&[]).unwrap());
    assert_eq!(nt.withheld(), vec![n3]);
    // A sync that served it, though the node held it already.
    assert!(nt.end_hold_after_sync(&[rev.oid()]).unwrap());
    assert!(nt.withheld().is_empty());
    assert_eq!(nt.read().judge(T0, SYNCED).node(&n3), NodeStatus::Revoked);
}

/// Sessions are judged with the authenticator's clock state: with an
/// Unsynced clock the handshake does not enforce validity windows (§13.3),
/// so neither does the node, and a peer past its NodeCert's `not_after`
/// is not closed (it would be refused and admitted in turn).
#[test]
fn sessions_are_judged_with_the_authenticators_clock_state() {
    let m = Mesh::new(31_109);
    let n1 = m.nodes["n1"].key.kid();
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), m.trust(&["n1", "n2", "n3", "n4"])).unwrap();
    let late = T0 + 400 * DAY;
    assert_eq!(nt.clock_state(), SYNCED);
    assert_eq!(nt.not_allied(&[n1], late).len(), 1);
    nt.set_clock(std::sync::Arc::new(move || (late, ClockState::Unsynced)));
    assert_eq!(nt.clock_state(), ClockState::Unsynced);
    assert!(
        nt.read()
            .judge(late, ClockState::Unsynced)
            .node(&n1)
            .is_allied()
    );
    assert!(nt.not_allied(&[n1], late).is_empty());
}

/// The hold's end never reaches the disk ahead of the certificate that
/// resolved the Revocation it rests on. op3's Revocation of n4 waits for a
/// NodeCert of n4 by op3; the authenticator stores one behind the store's
/// back (a joiner's bundle), which resolves it; the hold on n4 ends; the
/// node crashes before any sweep. After the restart n4 stays revoked.
#[test]
fn the_holds_end_reaches_the_disk_only_with_what_resolved_it() {
    let s = story(31_110);
    let n4 = s.n4.kid();
    let (moved, e1, e2) = (s.all[0].clone(), s.all[1].clone(), s.all[2].clone());
    let mut t = s.m.trust(&["n1", "n2", "n3", "n4"]);
    t.hold_withheld(&[n4]);
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), t).unwrap();
    let from = Source::Peer(kid_of("n2", &s.m));
    assert!(nt.insert_from(s.rev.clone(), from).unwrap().is_empty());
    let absorbed = nt.set().write().unwrap().absorb(vec![moved, e1, e2]);
    assert!(absorbed.contains(&s.rev.oid()), "{absorbed:?}");
    assert!(nt.end_hold_after_sync(&[s.rev.oid()]).unwrap());
    assert!(!nt.read().judge(T0, SYNCED).node(&n4).is_allied());
    // A crash: nothing else runs.
    drop(nt);
    let nt = NodeTrust::open(dir.path(), s.m.genesis_trust()).unwrap();
    assert!(nt.withheld().is_empty());
    assert!(nt.contains(&s.rev.oid()), "the Revocation waits again");
    let st = nt.read().judge(T0, SYNCED).node(&n4);
    assert!(!st.is_allied(), "{st:?}");
}

/// The pruner writes what the authenticator stored behind the store's
/// back before it rebuilds the set from the log, under the same lock, so
/// none of it is lost, now or after a restart.
#[test]
fn a_prune_keeps_what_the_authenticator_stored() {
    let mut s = story(31_111);
    let junk = expired_junk(&mut s.m);
    let n4 = s.n4.kid();
    let (moved, e1, e2) = (s.all[0].clone(), s.all[1].clone(), s.all[2].clone());
    let mut t = s.m.trust(&["n1", "n2", "n3", "n4"]);
    assert!(t.insert(junk).unwrap().is_stored());
    let dir = trust_common::tempdir();
    let nt = NodeTrust::open(dir.path(), t).unwrap();
    assert!(nt.insert(s.rev.clone()).unwrap().is_empty());
    let absorbed = nt
        .set()
        .write()
        .unwrap()
        .absorb(vec![moved.clone(), e1, e2]);
    assert!(absorbed.contains(&s.rev.oid()));
    assert!(nt.prune(T0).unwrap() > 0);
    assert!(nt.contains(&moved.oid()) && nt.contains(&s.rev.oid()));
    assert!(!nt.read().judge(T0, SYNCED).node(&n4).is_allied());
    // The next sweep hands them to the node, to push and act on.
    let swept = nt.sweep().unwrap();
    assert!(swept.contains(&moved.oid()) && swept.contains(&s.rev.oid()));
    assert!(nt.sweep().unwrap().is_empty());
    drop(nt);
    let nt = NodeTrust::open(dir.path(), s.m.genesis_trust()).unwrap();
    assert!(nt.contains(&moved.oid()) && nt.contains(&s.rev.oid()));
    assert!(!nt.read().judge(T0, SYNCED).node(&n4).is_allied());
}
