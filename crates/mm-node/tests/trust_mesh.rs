//! Real nodes over QUIC on loopback, authenticating with mm-admission's
//! `AlliedAuthenticator` against their trust stores (design §6.7, §8.3,
//! §9.4; v1.4 rows 23 and 33).
//!
//! A joiner whose kit held back a revoked node under key 9 keeps refusing
//! it, and a rogue with no admission, across restarts; a trust sync with a
//! peer that lacks the revocation does not end the hold, one with a peer
//! that holds it does; the joiner then joins the mesh, and the revocation
//! it learnt spreads on by eager push. A node with no Ready peer alerts on
//! a missing chain link and fetches it with GetObjects once a peer that
//! holds it is Ready; and its pruner runs on its own.

#[path = "../../mm-admission/tests/common/mod.rs"]
mod common;
mod trust_common;

use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use std::collections::BTreeSet;

use common::{DAY, Mesh, SYNCED, T0, hlc};
use mm_admission::ids::Oid;
use mm_admission::mint;
use mm_admission::net::{AlliedAuthenticator, system_clock};
use mm_admission::object::SignedObject;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{NodeStatus, TrustSet};
use mm_net::cbor::Value;
use mm_net::rpc::{op, prio, status};
use mm_net::{
    EndpointSettings, LinkClass, LinkEstimate, PeerId, Request, Response, Session, Transport,
};
use mm_node::trust::class;
use mm_node::{
    BoxFuture, Clock, Node, NodeConfig, NodeHandle, NodeParams, NodeTrust, PeerAddr, Service,
    Spawner, SystemClock, TestCodec,
};
use trust_common::{FAR, TAU, revoke_by, revoke_n3, store, story};

/// A node clock stopped at one time.
#[derive(Debug)]
struct At(u64);

impl Clock for At {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

/// Every task a node spawned, so a test can stop it whole (a crash).
#[derive(Clone, Default)]
struct Tasks(Arc<Mutex<Vec<tokio::task::AbortHandle>>>);

impl Tasks {
    fn spawner(&self) -> Spawner {
        let t = self.0.clone();
        Arc::new(move |f| {
            let h = tokio::spawn(f);
            t.lock().unwrap().push(h.abort_handle());
        })
    }

    fn abort(&self) {
        for h in self.0.lock().unwrap().drain(..) {
            h.abort();
        }
    }
}

fn peer_id(m: &Mesh, name: &str) -> PeerId {
    PeerId(m.nodes[name].key.kid().0)
}

fn auth(m: &Mesh, name: &str, trust: Arc<std::sync::RwLock<TrustSet>>) -> AlliedAuthenticator {
    let n = &m.nodes[name];
    AlliedAuthenticator::new(
        SigningKey::from_seed(&n.key.to_seed()),
        vec![n.hs.clone()],
        m.kit_for(name, &[]).bundle(),
        trust,
        system_clock(),
    )
}

struct Running {
    handle: NodeHandle,
    tasks: Tasks,
}

impl Running {
    fn stop(self) {
        self.handle.shutdown();
        self.tasks.abort();
    }

    fn addr(&self, m: &Mesh, name: &str) -> PeerAddr {
        PeerAddr {
            id: peer_id(m, name),
            name: name.into(),
            addr: self.handle.local_addr().unwrap(),
            link_rate_kbps: None,
        }
    }
}

fn start(m: &Mesh, name: &str, dir: &Path, initial: TrustSet, peers: Vec<PeerAddr>) -> Running {
    let nt = open(m, name, dir, initial);
    start_with(
        m,
        name,
        nt,
        peers,
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    )
}

fn open(m: &Mesh, name: &str, dir: &Path, mut initial: TrustSet) -> NodeTrust {
    // A node holds its own NodeKeys, as `AlliedAuthenticator::from_bootstrap`
    // makes it (a joiner's kit does not carry them).
    initial.insert(m.nodes[name].keys.clone()).unwrap();
    NodeTrust::open(dir, initial).unwrap()
}

/// Starts `name` on `nt`, whose store sits in its data directory. The
/// authenticator judges by the wall clock; `clock` is the node's own
/// (TTLs, and the mesh time its trust loop and pruner read).
fn start_with(
    m: &Mesh,
    name: &str,
    nt: NodeTrust,
    peers: Vec<PeerAddr>,
    params: NodeParams,
    clock: Arc<dyn Clock>,
) -> Running {
    start_served(m, name, nt, peers, params, clock, None)
}

/// As [`start_with`], with a [`Service`] beside the trust store.
fn start_served(
    m: &Mesh,
    name: &str,
    nt: NodeTrust,
    peers: Vec<PeerAddr>,
    params: NodeParams,
    clock: Arc<dyn Clock>,
    service: Option<Arc<dyn Service>>,
) -> Running {
    let a = Arc::new(auth(m, name, nt.set()));
    // The store judges sessions with the authenticator's clock state.
    nt.set_clock(system_clock());
    let dir = nt.data_dir();
    let mut config = NodeConfig::new(name, peer_id(m, name), dir);
    config.mesh_id = m.mesh.0;
    config.params = params;
    config.peers = peers;
    config.trust = Some(nt);
    let tasks = Tasks::default();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handle = Node::start_with(
        config,
        socket,
        a,
        Arc::new(TestCodec),
        clock,
        tasks.spawner(),
        service,
    )
    .unwrap();
    Running { handle, tasks }
}

/// Dials `to` at `addr` as a node holding `name`'s keys, with a trust set
/// in which `to` is allied. True if the session was admitted.
async fn admitted(m: &Mesh, name: &str, to: &str, addr: std::net::SocketAddr) -> bool {
    match dial(m, name, to, addr).await {
        Some((tr, s)) => {
            s.close(0, b"");
            tr.shutdown();
            true
        }
        None => false,
    }
}

/// Dials `to` at `addr` as `name` with a bare transport, which answers
/// nothing unless the test does.
async fn dial(
    m: &Mesh,
    name: &str,
    to: &str,
    addr: std::net::SocketAddr,
) -> Option<(Transport, Session)> {
    let t = m.trust(&["n1", "n2", "n3", "n4"]);
    let a = Arc::new(auth(m, name, Arc::new(std::sync::RwLock::new(t))));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tr = Transport::new(socket, EndpointSettings::new(mm_net::ALPN), a, 7).unwrap();
    let link = LinkClass::classify(&LinkEstimate {
        srtt: None,
        bw_kbps: None,
        loss: None,
    })
    .settings();
    let r = tokio::time::timeout(Duration::from_secs(20), tr.dial(addr, peer_id(m, to), link))
        .await
        .expect("the dial ends in time");
    match r {
        Ok(s) => Some((tr, s)),
        Err(_) => {
            tr.shutdown();
            None
        }
    }
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_and_a_rogue_node_stay_refused_across_joiner_restarts() {
    let mut m = Mesh::new(23_950);
    let rev = revoke_n3(&mut m);
    // A rogue: a node key with a NodeCert from op4, whom the root never
    // certified, and no endorsement.
    m.add_node(
        "x",
        "op4",
        &[],
        false,
        (T0 - DAY, T0 + 300 * DAY),
        hlc(T0 - DAY),
    );
    let n3 = m.nodes["n3"].key.kid();
    let dir = tempfile::tempdir().unwrap();

    // n1 holds the revocation; n2 does not, and is kept apart from n1.
    let n1 = start(&m, "n1", &dir.path().join("n1"), m.genesis_trust(), vec![]);
    n1.handle.insert_trust(rev.clone()).unwrap();
    let n2 = start(&m, "n2", &dir.path().join("n2"), m.genesis_trust(), vec![]);

    // n4 joins with a kit whose key 7 left n3's group out (key 9).
    let mut kit = m.kit_for("n4", &["n1", "n2", "n3"]);
    kit.withheld = vec![n3];
    let n4_dir = dir.path().join("n4");
    let n4 = start(&m, "n4", &n4_dir, kit.trust_set().unwrap(), vec![]);
    let addr = n4.handle.local_addr().unwrap();
    assert!(!admitted(&m, "n3", "n4", addr).await, "held back by key 9");
    assert!(!admitted(&m, "x", "n4", addr).await, "never admitted");
    assert!(
        admitted(&m, "n2", "n4", addr).await,
        "an allied node gets in"
    );

    // Restarted from its store alone: the hold is kept on disk.
    n4.stop();
    let n4 = start(&m, "n4", &n4_dir, m.genesis_trust(), vec![]);
    assert_eq!(n4.handle.trust().unwrap().withheld(), vec![n3]);
    let addr = n4.handle.local_addr().unwrap();
    assert!(!admitted(&m, "n3", "n4", addr).await, "still held back");
    assert!(!admitted(&m, "x", "n4", addr).await);

    // A complete sync with n2, which lacks the revocation: still held.
    n4.handle.add_peer(n2.addr(&m, "n2")).unwrap();
    let h = n4.handle.clone();
    wait_for("n4 ready with n2", || {
        h.trust_ready().unwrap().contains(&peer_id(&m, "n2"))
    })
    .await;
    assert_eq!(n4.handle.trust().unwrap().withheld(), vec![n3]);
    assert_eq!(n4.handle.trust_alerts().unwrap().withheld, vec![n3]);
    assert!(!admitted(&m, "n3", "n4", addr).await);

    // A sync with n1 brings it: the hold ends, n3 is now refused as
    // revoked, and n4 holds the revocation.
    n4.handle.add_peer(n1.addr(&m, "n1")).unwrap();
    wait_for("n4 ready with n1", || {
        h.trust_ready().unwrap().contains(&peer_id(&m, "n1"))
    })
    .await;
    wait_for("the hold to end", || {
        h.trust().unwrap().withheld().is_empty()
    })
    .await;
    assert!(n4.handle.trust().unwrap().contains(&rev.oid()));
    assert!(!admitted(&m, "n3", "n4", addr).await, "revoked");
    // n1 took n4 in: the joiner joined the mesh.
    let h1 = n1.handle.clone();
    wait_for("n1 ready with n4", || {
        h1.trust_ready().unwrap().contains(&peer_id(&m, "n4"))
    })
    .await;
    // n1 keeps n4's admission bundle, which it stored as it admitted n4,
    // on disk and in what it serves.
    let n4_cert = m.nodes["n4"].cert.encode();
    wait_for("n4's NodeCert in n1's log", || {
        h1.trust()
            .unwrap()
            .delta(None, class::TRUST, usize::MAX)
            .objects
            .contains(&n4_cert)
    })
    .await;
    // Eager push: n2 learns the revocation from n4.
    let h2 = n2.handle.clone();
    wait_for("the revocation to reach n2", || {
        h2.trust().unwrap().contains(&rev.oid())
    })
    .await;
    assert!(!admitted(&m, "n3", "n2", n2.handle.local_addr().unwrap()).await);

    // Restarted again: nothing of this is lost.
    n4.stop();
    let n4 = start(&m, "n4", &n4_dir, m.genesis_trust(), vec![]);
    assert!(n4.handle.trust().unwrap().withheld().is_empty());
    let addr = n4.handle.local_addr().unwrap();
    assert!(!admitted(&m, "n3", "n4", addr).await);
    assert!(!admitted(&m, "x", "n4", addr).await);
    assert!(admitted(&m, "n1", "n4", addr).await);
    n4.stop();
    n1.stop();
    n2.stop();
}

/// A Ready peer that its operator revokes is cut off at once (design
/// §8.6), and cannot come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_revoked_while_ready_is_closed_and_stays_out() {
    let mut m = Mesh::new(23_954);
    let rev = revoke_n3(&mut m);
    let dir = tempfile::tempdir().unwrap();
    let n1 = start(&m, "n1", &dir.path().join("n1"), m.genesis_trust(), vec![]);
    let n3 = start(
        &m,
        "n3",
        &dir.path().join("n3"),
        m.genesis_trust(),
        vec![n1.addr(&m, "n1")],
    );
    let h1 = n1.handle.clone();
    wait_for("n1 ready with n3", || {
        h1.trust_ready().unwrap().contains(&peer_id(&m, "n3"))
    })
    .await;
    n1.handle.insert_trust(rev).unwrap();
    wait_for("n3 cut off", || {
        !h1.connected().unwrap().contains(&peer_id(&m, "n3"))
    })
    .await;
    // n3 dials again; n1 refuses it.
    wait_for("a refusal", || h1.stats().unwrap().auth_refusals > 0).await;
    assert!(!h1.connected().unwrap().contains(&peer_id(&m, "n3")));
    n1.stop();
    n3.stop();
}

/// A peer whose trust sync is not done gets no items (design §9.4): it
/// can hold up its StateDelta answer, but it cannot fetch meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_still_syncing_gets_no_items() {
    let m = Mesh::new(23_956);
    let dir = tempfile::tempdir().unwrap();
    let mut params = NodeParams::for_tests();
    params.request_timeout = Duration::from_secs(2);
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let n1 = start_with(&m, "n1", nt, vec![], params, Arc::new(SystemClock));
    let addr = n1.handle.local_addr().unwrap();
    // n2, admitted, never answers n1's StateDelta.
    let (tr, s) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    for o in [op::MANIFEST_GET, op::CHUNK_GET, op::OFFER] {
        let r = s
            .call(
                &Request::new(o, Value::map([(0, Value::bytes(vec![0; 32]))])),
                prio::BULK,
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(r.status, status::BUSY, "op {o}");
    }
    assert!(n1.handle.trust_ready().unwrap().is_empty());
    s.close(0, b"");
    tr.shutdown();
    n1.stop();
}

/// A Ready peer's standing can change with an object that is no
/// Revocation: op3 revoked n2 under a second NodeCert of its own, which
/// gives the Revocation rule K's power only once n1 holds that NodeCert's
/// endorsement. Storing the endorsement cuts n2 off (§8.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endorsement_that_completes_a_revocation_closes_the_peer() {
    let mut m = Mesh::new(23_957);
    // A second NodeCert for n2's key, from op3, endorsed by the root.
    let node = m.nodes.remove("n2").unwrap();
    let at = hlc(T0 - 2 * DAY).max(m.ops["op3"].chain.last_hlc + 1);
    let cert = m.cert_for(&node.key, "n2", "op3", (T0 - 28 * DAY, T0 + 300 * DAY), at);
    let n2 = node.key.kid();
    m.nodes.insert("n2".into(), node);
    let signer = m.root.signer(&[1, 3, 5]).unwrap();
    let end = mint::endorse(&signer, &mut m.root_chain, m.mesh, &cert, 0, at + 1).unwrap();
    let rev = revoke_by(&mut m, "op3", "n2");
    let mut t = m.genesis_trust();
    assert!(t.insert(cert).unwrap().is_stored());
    assert!(t.insert(rev).unwrap().is_stored());
    // Without the endorsement the Revocation does not count.
    assert!(t.judge(T0, SYNCED).node(&n2).is_allied());
    let mut with = t.clone();
    assert!(with.insert(end.clone()).unwrap().is_stored());
    assert!(!with.judge(T0, SYNCED).node(&n2).is_allied());

    let dir = tempfile::tempdir().unwrap();
    let n1 = start(&m, "n1", &dir.path().join("n1"), t, vec![]);
    let n2n = start(
        &m,
        "n2",
        &dir.path().join("n2"),
        m.genesis_trust(),
        vec![n1.addr(&m, "n1")],
    );
    let h1 = n1.handle.clone();
    wait_for("n1 ready with n2", || {
        h1.trust_ready().unwrap().contains(&peer_id(&m, "n2"))
    })
    .await;
    n1.handle.insert_trust(end).unwrap();
    wait_for("n2 cut off", || {
        !h1.connected().unwrap().contains(&peer_id(&m, "n2"))
    })
    .await;
    n1.stop();
    n2n.stop();
}

/// A trust sync whose later page fails still acts on what an earlier page
/// stored: a peer posing as n1 sends n3's Revocation, then fails, and n2
/// cuts n3 off at once. The bookmark has moved past the Revocation, so no
/// retry would bring it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_from_a_page_before_a_failed_one_is_acted_on() {
    let mut m = Mesh::new(23_958);
    let rev = revoke_n3(&mut m);
    let dir = tempfile::tempdir().unwrap();
    let n2 = start(&m, "n2", &dir.path().join("n2"), m.genesis_trust(), vec![]);
    let n3 = start(
        &m,
        "n3",
        &dir.path().join("n3"),
        m.genesis_trust(),
        vec![n2.addr(&m, "n2")],
    );
    let h2 = n2.handle.clone();
    wait_for("n2 ready with n3", || {
        h2.trust_ready().unwrap().contains(&peer_id(&m, "n3"))
    })
    .await;
    let addr = n2.handle.local_addr().unwrap();
    let (tr, s) = dial(&m, "n1", "n2", addr).await.expect("n1 is allied");
    let fake = tokio::spawn({
        let s = s.clone();
        async move {
            let mut first = true;
            while let Ok(stream) = s.accept_stream().await {
                let Ok(req) = stream.read(Duration::from_secs(5)).await else {
                    continue;
                };
                let resp = if req.request.op == mm_node::trust::op::STATE_DELTA && first {
                    first = false;
                    Response::ok(Value::map([
                        (0, Value::Array(vec![Value::bytes(rev.encode())])),
                        (
                            1,
                            Value::map([(0, Value::bytes(vec![9; 8])), (1, Value::Uint(1))]),
                        ),
                        (2, Value::Bool(true)),
                    ]))
                } else {
                    Response::error(status::INTERNAL)
                };
                let _ = req.respond(&resp).await;
            }
        }
    });
    wait_for("n3 cut off", || {
        !h2.connected().unwrap().contains(&peer_id(&m, "n3"))
    })
    .await;
    fake.abort();
    s.close(0, b"");
    tr.shutdown();
    n2.stop();
    n3.stop();
}

/// Two genesis nodes: each syncs the other's trust set and only then counts
/// the session Ready (design §8.6), and nothing is alerted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_ready_only_after_its_trust_sync() {
    let m = Mesh::new(23_951);
    let dir = tempfile::tempdir().unwrap();
    let n1 = start(&m, "n1", &dir.path().join("n1"), m.genesis_trust(), vec![]);
    let n2 = start(
        &m,
        "n2",
        &dir.path().join("n2"),
        m.genesis_trust(),
        vec![n1.addr(&m, "n1")],
    );
    let (h1, h2) = (n1.handle.clone(), n2.handle.clone());
    wait_for("both ready", || {
        h2.trust_ready().unwrap() == vec![peer_id(&m, "n1")]
            && h1.trust_ready().unwrap() == vec![peer_id(&m, "n2")]
    })
    .await;
    assert!(n1.handle.trust_alerts().unwrap().is_empty());
    n1.stop();
    n2.stop();
}

/// n2 misses op3's vote, a link of op3's chain under its `last_good`, so
/// it holds n4 back (mesh time 60 days on). With no Ready peer it alerts
/// with the evidence. n1 holds the vote, but n2's bookmark at n1 is past
/// it, so the trust sync brings nothing: only the fetch after the sync
/// does, with GetObjects. The alert clears and n4 is revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_link_is_alerted_then_fetched_from_a_ready_peer() {
    let s = story(23_952);
    let m = &s.m;
    let dir = tempfile::tempdir().unwrap();
    let at = || -> Arc<dyn Clock> { Arc::new(At(TAU)) };
    let full = open(m, "n1", &dir.path().join("n1"), store(&s, &[]));
    let gap = open(m, "n2", &dir.path().join("n2"), store(&s, &[&s.vote]));
    // n2 already holds everything in n1's log, as far as its bookmark goes.
    let end = full.delta(None, class::ALL, usize::MAX).upto;
    gap.set_bookmark(&m.nodes["n1"].key.kid(), end).unwrap();
    let n1 = start_with(m, "n1", full, vec![], NodeParams::for_tests(), at());
    let n2 = start_with(m, "n2", gap, vec![], NodeParams::for_tests(), at());
    let h2 = n2.handle.clone();
    h2.check_trust().unwrap();
    wait_for("the alert", || {
        !h2.trust_alerts().unwrap().missing_links.is_empty()
    })
    .await;
    let a = h2.trust_alerts().unwrap().missing_links;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].oid, s.vote.oid());
    assert_eq!(a[0].key, m.ops["op3"].key.kid());
    assert!(a[0].undecided.contains(&s.rev.oid()));
    let n4 = s.n4.kid();
    assert!(
        !h2.trust()
            .unwrap()
            .read()
            .judge(TAU, SYNCED)
            .node(&n4)
            .is_allied()
    );
    h2.add_peer(n1.addr(m, "n1")).unwrap();
    wait_for("the link fetched", || {
        h2.trust().unwrap().contains(&s.vote.oid())
    })
    .await;
    wait_for("the alert cleared", || {
        h2.trust_alerts().unwrap().missing_links.is_empty()
    })
    .await;
    assert_eq!(
        h2.trust().unwrap().read().judge(TAU, SYNCED).node(&n4),
        NodeStatus::Revoked
    );
    n1.stop();
    n2.stop();
}

/// What the node holds of the trust class, genesis aside.
fn trust_oids(t: &TrustSet, genesis: &Oid) -> BTreeSet<Oid> {
    t.objects()
        .into_iter()
        .filter(|o| o.object_type().is_trust_class() && o.oid() != *genesis)
        .map(SignedObject::oid)
        .collect()
}

/// The node runs the §9.1 pruner on its own, at its mesh time, deleting
/// exactly what the trust store's `kept_links` leaves out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_prunes_on_its_own() {
    let s = story(23_953);
    let m = &s.m;
    let genesis = m.genesis.oid();
    let dir = tempfile::tempdir().unwrap();
    let nt = open(m, "n1", &dir.path().join("n1"), store(&s, &[]));
    let before = trust_oids(&nt.read(), &genesis);
    let kept: BTreeSet<Oid> = nt.read().kept_links(FAR).into_iter().collect();
    let want: BTreeSet<Oid> = before.intersection(&kept).copied().collect();
    assert!(want.len() < before.len());
    let mut params = NodeParams::for_tests();
    params.trust_check_interval = Duration::from_millis(50);
    params.trust_prune_interval = Duration::from_millis(100);
    let n1 = start_with(m, "n1", nt, vec![], params, Arc::new(At(FAR)));
    let h = n1.handle.clone();
    wait_for("the pruner", || {
        trust_oids(&h.trust().unwrap().read(), &genesis) == want
    })
    .await;
    n1.stop();
}

// ---------------------------------------------------------------------------
// Review of pull request #31: sessions judged before Ready and on every
// trust pass, no push to a peer the batch revokes, a sync that must end,
// and a store error that keeps the bookmark.
// ---------------------------------------------------------------------------

/// A node clock a test can move.
#[derive(Debug)]
struct Settable(std::sync::atomic::AtomicU64);

impl Clock for Settable {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A StateDelta answer.
fn page(objects: Vec<Vec<u8>>, upto: ([u8; 8], u64), more: bool) -> Response {
    Response::ok(Value::map([
        (
            0,
            Value::Array(objects.into_iter().map(Value::bytes).collect()),
        ),
        (
            1,
            Value::map([(0, Value::bytes(upto.0.to_vec())), (1, Value::Uint(upto.1))]),
        ),
        (2, Value::Bool(more)),
    ]))
}

/// Answers every request on a bare session `s` with `answer` (async, so a
/// test can hold an answer back) until the session ends.
fn fake<F, Fut>(s: &Session, answer: F) -> tokio::task::JoinHandle<()>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response> + Send,
{
    let s = s.clone();
    tokio::spawn(async move {
        while let Ok(stream) = s.accept_stream().await {
            let Ok(req) = stream.read(Duration::from_secs(5)).await else {
                continue;
            };
            let resp = answer(req.request.clone()).await;
            let _ = req.respond(&resp).await;
        }
    })
}

/// The close code a bare session was closed with by its peer.
async fn close_code(s: &Session) -> Option<u32> {
    let e = tokio::time::timeout(Duration::from_secs(20), s.closed())
        .await
        .expect("the session closes in time");
    match e {
        quinn::ConnectionError::ApplicationClosed(c) => {
            u32::try_from(c.error_code.into_inner()).ok()
        }
        _ => None,
    }
}

/// n3's Revocation is stored while its session syncs, with nothing that
/// closes the session for it (as when it arrives while the session is held
/// for a probe of the one it replaces): the session is judged again before
/// it is Ready, so it never is, and is closed as revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_revoked_during_its_sync_never_becomes_ready() {
    let mut m = Mesh::new(31_151);
    let rev = revoke_n3(&mut m);
    let dir = tempfile::tempdir().unwrap();
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let n1 = start_with(
        &m,
        "n1",
        nt.clone(),
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    );
    let addr = n1.handle.local_addr().unwrap();
    let (tr, s) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    let asked = Arc::new(tokio::sync::Notify::new());
    let go = Arc::new(tokio::sync::Notify::new());
    let server = fake(&s, {
        let (asked, go) = (asked.clone(), go.clone());
        move |req| {
            let (asked, go) = (asked.clone(), go.clone());
            async move {
                if req.op != mm_node::trust::op::STATE_DELTA {
                    return Response::error(status::INTERNAL);
                }
                let wait = go.notified();
                asked.notify_one();
                wait.await;
                page(vec![], ([3; 8], 0), false)
            }
        }
    });
    asked.notified().await;
    // Behind the node's back: no session is closed for it.
    assert_eq!(nt.insert(rev).unwrap().len(), 1);
    go.notify_one();
    assert_eq!(close_code(&s).await, Some(mm_net::rpc::close::REVOKED));
    assert_eq!(n1.handle.stats().unwrap().sessions_ready, 0);
    assert!(n1.handle.trust_ready().unwrap().is_empty());
    server.abort();
    tr.shutdown();
    n1.stop();
}

/// Nothing is stored, but n2's NodeCert passes its `not_after` on n1's
/// clock while the session is Ready: the trust loop judges every session
/// on each pass and closes it (§8.6), and no later session of n2's gets
/// Ready either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_whose_cert_expires_while_ready_is_closed() {
    let m = Mesh::new(31_152);
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(Settable(std::sync::atomic::AtomicU64::new(
        SystemClock.now_ms(),
    )));
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let mut params = NodeParams::for_tests();
    // The pruner is not what this is about.
    params.trust_prune_interval = Duration::from_secs(3600);
    let n1 = start_with(&m, "n1", nt, vec![], params, clock.clone());
    let n2 = start(
        &m,
        "n2",
        &dir.path().join("n2"),
        m.genesis_trust(),
        vec![n1.addr(&m, "n1")],
    );
    let h1 = n1.handle.clone();
    let p2 = peer_id(&m, "n2");
    wait_for("n1 ready with n2", || {
        h1.trust_ready().unwrap().contains(&p2)
    })
    .await;
    clock
        .0
        .store(T0 + 400 * DAY, std::sync::atomic::Ordering::SeqCst);
    wait_for("n2 cut off", || !h1.trust_ready().unwrap().contains(&p2)).await;
    let ready = h1.stats().unwrap().sessions_ready;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(h1.stats().unwrap().sessions_ready, ready);
    assert!(!h1.trust_ready().unwrap().contains(&p2));
    n1.stop();
    n2.stop();
}

/// A batch that revokes a Ready peer closes its session before the batch
/// is pushed, so that peer is not sent it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_that_revokes_a_ready_peer_is_not_pushed_to_it() {
    let mut m = Mesh::new(31_153);
    let rev = revoke_n3(&mut m);
    let dir = tempfile::tempdir().unwrap();
    let n1 = start(&m, "n1", &dir.path().join("n1"), m.genesis_trust(), vec![]);
    let n3 = start(
        &m,
        "n3",
        &dir.path().join("n3"),
        m.genesis_trust(),
        vec![n1.addr(&m, "n1")],
    );
    let h1 = n1.handle.clone();
    let p3 = peer_id(&m, "n3");
    wait_for("n1 ready with n3", || {
        h1.trust_ready().unwrap().contains(&p3)
    })
    .await;
    let pushes = h1.stats().unwrap().trust_pushes;
    h1.insert_trust(rev).unwrap();
    assert_eq!(h1.stats().unwrap().trust_pushes, pushes);
    wait_for("n3 cut off", || !h1.connected().unwrap().contains(&p3)).await;
    n1.stop();
    n3.stop();
}

/// A trust sync must end (§9.4): a peer whose page says `more` without
/// moving on, and one that moves on for ever, have their sessions closed
/// as protocol violations, never Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_that_does_not_end_is_refused() {
    let m = Mesh::new(31_154);
    let dir = tempfile::tempdir().unwrap();
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let mut params = NodeParams::for_tests();
    params.trust_sync_max_pages = 5;
    let n1 = start_with(&m, "n1", nt, vec![], params, Arc::new(SystemClock));
    let addr = n1.handle.local_addr().unwrap();

    // n2 answers the same page again and again.
    let (tr, s) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let asks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = fake(&s, {
        let asks = asks.clone();
        move |_| {
            asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { page(vec![], ([5; 8], 3), true) }
        }
    });
    assert_eq!(
        close_code(&s).await,
        Some(mm_net::rpc::close::PROTOCOL_VIOLATION)
    );
    assert_eq!(asks.load(std::sync::atomic::Ordering::SeqCst), 2);
    server.abort();
    tr.shutdown();

    // n3 moves on with every page, for ever.
    let (tr, s) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    let asks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = fake(&s, {
        let asks = asks.clone();
        move |_| {
            let n = asks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move { page(vec![], ([6; 8], n + 1), true) }
        }
    });
    assert_eq!(
        close_code(&s).await,
        Some(mm_net::rpc::close::PROTOCOL_VIOLATION)
    );
    assert_eq!(asks.load(std::sync::atomic::Ordering::SeqCst), 5);
    server.abort();
    tr.shutdown();
    assert_eq!(n1.handle.stats().unwrap().sessions_ready, 0);
    n1.stop();
}

/// Row 35 (f): a peer whose StateDelta pages carry more junk than
/// `peer_junk_budget` (bytes that decode to no object) has its sync ended
/// and its session closed, never Ready; it is refused for 10 min and named
/// in the alerts, while another peer still gets Ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_past_its_junk_budget_never_becomes_ready_and_is_refused() {
    let m = Mesh::new(35_951);
    let dir = tempfile::tempdir().unwrap();
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let n1 = start_with(
        &m,
        "n1",
        nt.clone(),
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    );
    let addr = n1.handle.local_addr().unwrap();
    let (tr, s) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let server = fake(&s, |req| async move {
        if req.op != mm_node::trust::op::STATE_DELTA {
            return Response::error(status::INTERNAL);
        }
        // Ten pages of ten 1000-byte runs of junk, each moving on.
        let at = req
            .body
            .get(0)
            .and_then(|v| v.get(1))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let junk = (0..10).map(|i| vec![0xff ^ (at as u8 + i); 1000]).collect();
        page(junk, ([9; 8], at + 1), at + 1 < 10)
    });
    assert_eq!(
        close_code(&s).await,
        Some(mm_net::rpc::close::PROTOCOL_VIOLATION)
    );
    server.abort();
    tr.shutdown();
    let p2 = m.nodes["n2"].key.kid();
    assert!(nt.cut_off(&p2));
    assert_eq!(nt.alerts().cut_off, vec![p2]);
    assert_eq!(n1.handle.stats().unwrap().sessions_ready, 0);
    // Refused while cut off.
    if let Some((tr, s)) = dial(&m, "n2", "n1", addr).await {
        assert_eq!(close_code(&s).await, Some(mm_net::rpc::close::REFUSED));
        tr.shutdown();
    }
    assert_eq!(n1.handle.stats().unwrap().sessions_ready, 0);
    // n3, honest, gets Ready.
    let (tr, s) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    let server = fake(&s, |_| async { page(vec![], ([3; 8], 0), false) });
    wait_for("n3 ready", || {
        n1.handle.stats().unwrap().sessions_ready == 1
    })
    .await;
    assert!(!nt.cut_off(&m.nodes["n3"].key.kid()));
    server.abort();
    tr.shutdown();
    n1.stop();
}

/// Row 35 (c): n3 pushes ten PeerRecords of its own, one after another;
/// n1 stores each and sends n2 only what `peer_record_pace` allows (four
/// at once), the rest held back: one interval on it gets the newest held,
/// and only it. n3 is not cut off for six small records beyond the pace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_records_go_on_at_the_pace() {
    // `peer_record_min_interval` of 1.5 s, so the held-back record goes
    // within the test.
    let m = Mesh::new_with(35_952, vec![(39, mm_admission::cbor::Value::Uint(1_500))]);
    let dir = tempfile::tempdir().unwrap();
    let nt = open(
        &m,
        "n1",
        &dir.path().join("n1"),
        m.trust(&["n1", "n2", "n3", "n4"]),
    );
    let n1 = start_with(
        &m,
        "n1",
        nt.clone(),
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    );
    let addr = n1.handle.local_addr().unwrap();
    let records_seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (tr2, s2) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let server2 = fake(&s2, {
        let seen = records_seen.clone();
        move |req| {
            let seen = seen.clone();
            async move {
                if req.op == mm_node::trust::op::PUT_OBJECTS {
                    let n = req
                        .body
                        .get(0)
                        .and_then(Value::as_array)
                        .map_or(0, |a| a.len() as u64);
                    seen.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                    return Response::ok(Value::map([(0, Value::Array(vec![]))]));
                }
                page(vec![], ([2; 8], 0), false)
            }
        }
    });
    let (tr3, s3) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    let server3 = fake(&s3, |_| async { page(vec![], ([3; 8], 0), false) });
    wait_for("both ready", || {
        n1.handle.stats().unwrap().sessions_ready == 2
    })
    .await;
    // Counted Ready just before it is listed Ready, and pushes go only to
    // listed sessions.
    wait_for("both listed Ready", || {
        n1.handle.trust_ready().unwrap().len() == 2
    })
    .await;
    let k3 = &m.nodes["n3"].key;
    let records: Vec<Vec<u8>> = (0..10u64)
        .map(|i| {
            mint::peer_record(
                k3,
                m.mesh,
                mm_admission::object::PeerRecord {
                    seq: 1_000 + i,
                    addrs: vec![],
                    links: vec![],
                    queue: None,
                    time: None,
                    disc_epoch: 1,
                    sw: "t".into(),
                    elog: None,
                },
                hlc(T0) + i,
            )
            .unwrap()
            .encode()
        })
        .collect();
    // One at a time, each the newest when it arrives.
    for r in &records {
        let resp = s3
            .call(
                &mm_node::trust::put_request(std::slice::from_ref(r)),
                prio::AUTH,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(resp.is_ok());
    }
    wait_for("four records pushed", || {
        records_seen.load(std::sync::atomic::Ordering::SeqCst) >= 4
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(records_seen.load(std::sync::atomic::Ordering::SeqCst), 4);
    assert!(!nt.cut_off(&k3.kid()));
    // An interval on, the newest held goes, and only it.
    wait_for("the newest record pushed", || {
        records_seen.load(std::sync::atomic::Ordering::SeqCst) == 5
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    assert_eq!(records_seen.load(std::sync::atomic::Ordering::SeqCst), 5);
    server2.abort();
    server3.abort();
    tr2.shutdown();
    tr3.shutdown();
    n1.stop();
}

/// n1's own store fails (a write to its waiting rows is refused) while
/// n2's page brings a Revocation that waits for its signer: the bookmark
/// stays before the page, the page is pulled again once the store works,
/// and the waiting Revocation survives a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_error_keeps_the_bookmark_before_a_waiting_revocation() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut m = Mesh::new(31_155);
    let waiting = {
        let k = SigningKey::generate(&mut m.rng);
        let subject = SigningKey::generate(&mut m.rng).kid();
        mint::revoke_chained(
            &k,
            &mut mint::Chain::new(),
            m.mesh,
            mm_admission::object::Revocation {
                subject,
                subject_kind: mm_admission::object::revoke::NODE,
                reason: mm_admission::object::revoke::MISBEHAVIOUR,
                effective: T0,
                last_good: None,
                evidence: vec![],
            },
            hlc(T0),
        )
        .unwrap()
    };
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("n1");
    let nt = open(&m, "n1", &data, m.genesis_trust());
    // The disk refuses every new waiting row until the test lifts it.
    let db = rusqlite::Connection::open(data.join("trust.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse BEFORE INSERT ON pending
         BEGIN SELECT RAISE(ABORT, 'the disk fails'); END;",
    )
    .unwrap();
    let n1 = start_with(
        &m,
        "n1",
        nt.clone(),
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    );
    let addr = n1.handle.local_addr().unwrap();
    let (tr, s) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let asks = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let server = fake(&s, {
        let (asks, w) = (asks.clone(), waiting.encode());
        move |req| {
            let (asks, w) = (asks.clone(), w.clone());
            async move {
                if req.op != mm_node::trust::op::STATE_DELTA {
                    return Response::error(status::INTERNAL);
                }
                asks.fetch_add(1, SeqCst);
                page(vec![w], ([4; 8], 1), false)
            }
        }
    });
    let a = asks.clone();
    wait_for("the page asked for again", || a.load(SeqCst) >= 2).await;
    let n2 = m.nodes["n2"].key.kid();
    assert!(nt.bookmark(&n2).is_none());
    assert!(n1.handle.trust_ready().unwrap().is_empty());
    db.execute_batch("DROP TRIGGER refuse").unwrap();
    let h1 = n1.handle.clone();
    let p2 = peer_id(&m, "n2");
    wait_for("n1 ready with n2", || {
        h1.trust_ready().unwrap().contains(&p2)
    })
    .await;
    assert_eq!(nt.bookmark(&n2), Some(([4; 8], 1)));
    server.abort();
    s.close(0, b"");
    tr.shutdown();
    n1.stop();
    drop(nt);
    let nt = NodeTrust::open(&data, m.genesis_trust()).unwrap();
    assert_eq!(
        nt.read().pending_len(),
        1,
        "the waiting Revocation was lost"
    );
}

/// A client service as mm-mail's is to the node: it pushes its own
/// StateDelta (`{0: [records]}`) to each neighbour whose session it hears
/// of, and records what reaches it.
#[derive(Default)]
struct Pusher {
    /// Each request served: its op, and whether its key 0 is an array
    /// (a directory push) rather than anything else (a trust request).
    seen: Mutex<Vec<(u64, bool)>>,
    /// The node sessions it heard of.
    sessions: AtomicU64,
}

/// The service's directory push, as mm-mail sends it.
fn directory_push() -> Request {
    Request::new(
        mm_node::trust::op::STATE_DELTA,
        Value::map([(
            0,
            Value::Array(vec![Value::map([
                (0, Value::Uint(1)),
                (1, Value::bytes(vec![7; 16])),
                (2, Value::bytes(vec![9; 64])),
            ])]),
        )]),
    )
}

fn is_push(r: &Request) -> bool {
    r.op == mm_node::trust::op::STATE_DELTA && r.body.get(0).and_then(Value::as_array).is_some()
}

impl Pusher {
    fn pushes(&self) -> usize {
        self.seen.lock().unwrap().iter().filter(|(_, a)| *a).count()
    }

    fn trust_requests(&self) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(o, a)| mm_node::trust::is_trust_op(*o) && !*a)
            .count()
    }

    fn sessions(&self) -> u64 {
        self.sessions.load(SeqCst)
    }
}

impl Service for Pusher {
    fn is_device(&self, _: &PeerId) -> bool {
        false
    }

    fn handle(&self, _: PeerId, request: Request) -> BoxFuture<Response> {
        self.seen
            .lock()
            .unwrap()
            .push((request.op, is_push(&request)));
        Box::pin(std::future::ready(Response::ok(Value::Null)))
    }

    fn node_session(&self, session: &Session) {
        self.sessions.fetch_add(1, SeqCst);
        let s = session.clone();
        tokio::spawn(async move {
            let _ = s
                .call(&directory_push(), prio::STATE, Duration::from_secs(10))
                .await;
        });
    }
}

/// Two nodes that each run a client service beside their trust store:
/// the trust sync reaches the trust store, not the service (which would
/// answer it with nothing a sync can read, so neither would be Ready),
/// and each service's own StateDelta push reaches the other's service,
/// not the trust store (which would refuse it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_a_service_serves_trust_sync_and_passes_on_its_push() {
    let m = Mesh::new(31_161);
    let dir = tempfile::tempdir().unwrap();
    let (p1, p2) = (Arc::new(Pusher::default()), Arc::new(Pusher::default()));
    let nt1 = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let n1 = start_served(
        &m,
        "n1",
        nt1,
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
        Some(p1.clone()),
    );
    let nt2 = open(&m, "n2", &dir.path().join("n2"), m.genesis_trust());
    let n2 = start_served(
        &m,
        "n2",
        nt2,
        vec![n1.addr(&m, "n1")],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
        Some(p2.clone()),
    );
    let (h1, h2) = (n1.handle.clone(), n2.handle.clone());
    wait_for("both ready", || {
        h2.trust_ready().unwrap() == vec![peer_id(&m, "n1")]
            && h1.trust_ready().unwrap() == vec![peer_id(&m, "n2")]
    })
    .await;
    wait_for("each service's push", || {
        p1.pushes() == 1 && p2.pushes() == 1
    })
    .await;
    assert_eq!((p1.trust_requests(), p2.trust_requests()), (0, 0));
    assert_eq!((p1.sessions(), p2.sessions()), (1, 1));
    n1.stop();
    n2.stop();
}

/// The service hears of a node session only once its trust sync is done
/// (§8.6: nothing but the sync moves before Ready), and its push then
/// goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_service_hears_of_a_node_session_only_once_it_is_ready() {
    let m = Mesh::new(31_162);
    let dir = tempfile::tempdir().unwrap();
    let p1 = Arc::new(Pusher::default());
    let nt = open(&m, "n1", &dir.path().join("n1"), m.genesis_trust());
    let n1 = start_served(
        &m,
        "n1",
        nt,
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
        Some(p1.clone()),
    );
    let addr = n1.handle.local_addr().unwrap();
    let (tr, s) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let asked = Arc::new(tokio::sync::Notify::new());
    let go = Arc::new(tokio::sync::Notify::new());
    let pushed = Arc::new(AtomicU64::new(0));
    let server = fake(&s, {
        let (asked, go, pushed) = (asked.clone(), go.clone(), pushed.clone());
        move |req| {
            let (asked, go, pushed) = (asked.clone(), go.clone(), pushed.clone());
            async move {
                if is_push(&req) {
                    pushed.fetch_add(1, SeqCst);
                    return Response::ok(Value::Null);
                }
                if req.op != mm_node::trust::op::STATE_DELTA {
                    return Response::error(status::INTERNAL);
                }
                let wait = go.notified();
                asked.notify_one();
                wait.await;
                page(vec![], ([3; 8], 0), false)
            }
        }
    });
    asked.notified().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(p1.sessions(), 0, "no node session before Ready");
    assert_eq!(pushed.load(SeqCst), 0);
    go.notify_one();
    let h1 = n1.handle.clone();
    wait_for("ready", || {
        h1.trust_ready().unwrap() == vec![peer_id(&m, "n2")]
    })
    .await;
    wait_for("the push", || pushed.load(SeqCst) == 1).await;
    assert_eq!(p1.sessions(), 1);
    server.abort();
    tr.shutdown();
    n1.stop();
}

/// Row 40 (a): through n3, the thief of n4's key pushes ten Revocations
/// of it, best last, one after another; n1 stores each (each displaces the
/// one before) and sends n2 only what the pace allows (four at once), then,
/// an interval on, what decides of the group, and only it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocations_go_on_at_the_pace() {
    // `peer_record_min_interval` of 4 s, so what was held back goes within
    // the test, and not before the first four are counted.
    let m = Mesh::new_with(40_951, vec![(39, mm_admission::cbor::Value::Uint(4_000))]);
    let dir = tempfile::tempdir().unwrap();
    let nt = open(
        &m,
        "n1",
        &dir.path().join("n1"),
        m.trust(&["n1", "n2", "n3", "n4"]),
    );
    let n1 = start_with(
        &m,
        "n1",
        nt.clone(),
        vec![],
        NodeParams::for_tests(),
        Arc::new(SystemClock),
    );
    let addr = n1.handle.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (tr2, s2) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let server2 = fake(&s2, {
        let seen = seen.clone();
        move |req| {
            let seen = seen.clone();
            async move {
                if req.op == mm_node::trust::op::PUT_OBJECTS {
                    if let Some(a) = req.body.get(0).and_then(Value::as_array) {
                        let mut s = seen.lock().unwrap();
                        for o in a {
                            if let Some(b) = o.as_bytes() {
                                s.push(b.to_vec());
                            }
                        }
                    }
                    return Response::ok(Value::map([(0, Value::Array(vec![]))]));
                }
                page(vec![], ([2; 8], 0), false)
            }
        }
    });
    let (tr3, s3) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    let server3 = fake(&s3, |_| async { page(vec![], ([3; 8], 0), false) });
    wait_for("both ready", || {
        n1.handle.stats().unwrap().sessions_ready == 2
    })
    .await;
    // Counted Ready just before it is listed Ready, and pushes go only to
    // listed sessions.
    wait_for("both listed Ready", || {
        n1.handle.trust_ready().unwrap().len() == 2
    })
    .await;
    let k4 = SigningKey::from_seed(&m.nodes["n4"].key.to_seed());
    let mut revs: Vec<SignedObject> = (0..10u64)
        .map(|i| {
            mint::revoke_self(
                &k4,
                m.mesh,
                mm_admission::object::Revocation {
                    subject: k4.kid(),
                    subject_kind: mm_admission::object::revoke::NODE,
                    reason: mm_admission::object::revoke::COMPROMISE,
                    effective: T0,
                    last_good: None,
                    evidence: vec![],
                },
                hlc(T0) + i,
            )
            .unwrap()
        })
        .collect();
    revs.sort_by_key(|r| std::cmp::Reverse(r.oid()));
    for r in &revs {
        let resp = s3
            .call(
                &mm_node::trust::put_request(&[r.encode()]),
                prio::AUTH,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(resp.is_ok());
    }
    let count = || seen.lock().unwrap().len();
    wait_for("four pushed", || count() >= 4).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(), 4);
    let last = revs.last().unwrap();
    assert!(nt.contains(&last.oid()));
    assert_eq!(revs.iter().filter(|r| nt.contains(&r.oid())).count(), 1);
    // An interval on, the one held goes, and only it: the group is owed no
    // more, so nothing goes at the turn after.
    wait_for("the kept one pushed", || count() == 5).await;
    tokio::time::sleep(Duration::from_millis(5_000)).await;
    assert_eq!(count(), 5);
    assert_eq!(seen.lock().unwrap()[4], last.encode());
    assert!(!nt.cut_off(&m.nodes["n3"].key.kid()));
    server2.abort();
    server3.abort();
    tr2.shutdown();
    tr3.shutdown();
    n1.stop();
}

/// Design v1.4 row 40 (e) between real nodes: op1's tool revokes op1's key
/// through n1, which sends the Revocation to n2. A thief of the key, as
/// n3, sends n2 its lowest Revocation of op1 and three heads that join
/// lower ([`common::own_again`]): n2 deletes the honest one, sends the
/// thief's on to n1 at the group's pace, and n1 deletes it too, but keeps
/// it aside. Once the thief's lower one comes the same way, the honest one
/// decides again: n1 stores it again and sends it to n2, which takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_revocation_deleted_everywhere_goes_again_once_it_decides_again() {
    // `peer_record_min_interval` of 1.5 s, so a turn the pace holds back
    // comes within the test.
    let m = Mesh::new_with(40_951, vec![(39, mm_admission::cbor::Value::Uint(1_500))]);
    let s = common::own_again(&m);
    let honest = s.honest.oid();
    let dir = tempfile::tempdir().unwrap();
    let initial = || {
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        for x in &s.stmts {
            assert!(t.insert(x.clone()).unwrap().is_stored());
        }
        t
    };
    let n1 = start(&m, "n1", &dir.path().join("n1"), initial(), vec![]);
    let n2 = start(
        &m,
        "n2",
        &dir.path().join("n2"),
        initial(),
        vec![n1.addr(&m, "n1")],
    );
    let (h1, h2) = (n1.handle.clone(), n2.handle.clone());
    let (t1, t2) = (h1.trust().unwrap(), h2.trust().unwrap());
    let (p1, p2, p3) = (peer_id(&m, "n1"), peer_id(&m, "n2"), peer_id(&m, "n3"));
    wait_for("n1 and n2 ready", || {
        h1.trust_ready().unwrap().contains(&p2) && h2.trust_ready().unwrap().contains(&p1)
    })
    .await;
    h1.insert_trust(s.honest.clone()).unwrap();
    wait_for("n2 holds the honest one", || t2.contains(&honest)).await;
    let (tr3, s3) = dial(&m, "n3", "n2", h2.local_addr().unwrap())
        .await
        .expect("n3 is allied");
    let server3 = fake(&s3, |_| async { page(vec![], ([3; 8], 0), false) });
    wait_for("n2 ready with n3", || {
        h2.trust_ready().unwrap().contains(&p3)
    })
    .await;
    let put = |o: &SignedObject| {
        let req = mm_node::trust::put_request(&[o.encode()]);
        let s3 = s3.clone();
        async move {
            let resp = s3
                .call(&req, prio::AUTH, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(resp.is_ok());
        }
    };
    for r in std::iter::once(&s.low).chain(&s.heads) {
        put(r).await;
    }
    wait_for("n2 deleted it", || !t2.contains(&honest)).await;
    wait_for("n1 deleted it too", || !t1.contains(&honest)).await;
    assert_eq!(t1.own_revocations(), vec![honest], "kept aside on n1");
    assert!(t2.own_revocations().is_empty());
    put(&s.lower).await;
    wait_for("n1 stores it again", || t1.contains(&honest)).await;
    wait_for("n2 takes it again from n1", || t2.contains(&honest)).await;
    server3.abort();
    tr3.shutdown();
    n1.stop();
    n2.stop();
}

/// Row 40 (e) and §9.4: the pages of one push go one after another, each
/// once the one before was answered. With one object a page, n1 sends n3
/// (a bare session that holds each answer a while) the group's turn once
/// the thief's lower Revocation makes the honest one decide again: the
/// lower one first, the honest one last, and no page while another is
/// unanswered, so a peer has stored the lower one when the honest one
/// comes, and takes it. Pages sent side by side could come the other way
/// round, and the peer would refuse the honest one until the group's next
/// turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pages_of_a_push_go_one_after_another() {
    let m = Mesh::new(40_952);
    let s = common::own_again(&m);
    let honest = s.honest.oid();
    let dir = tempfile::tempdir().unwrap();
    let mut initial = m.trust(&["n1", "n2", "n3", "n4"]);
    for x in &s.stmts {
        assert!(initial.insert(x.clone()).unwrap().is_stored());
    }
    let nt = open(&m, "n1", &dir.path().join("n1"), initial);
    nt.insert_own(s.honest.clone()).unwrap();
    let n2 = mm_admission::trust::Source::Peer(m.nodes["n2"].key.kid());
    for r in std::iter::once(&s.low).chain(&s.heads) {
        nt.insert_from(r.clone(), n2).unwrap();
    }
    assert!(!nt.contains(&honest), "deleted from the trust set");
    let mut params = NodeParams::for_tests();
    params.trust_page_bytes = 1;
    let n1 = start_with(&m, "n1", nt, vec![], params, Arc::new(SystemClock));
    let h1 = n1.handle.clone();
    let (tr, s3) = dial(&m, "n3", "n1", h1.local_addr().unwrap())
        .await
        .expect("n3 is allied");
    // Each PutObjects of op1's Revocations n3 gets: its objects, and how
    // many of those were unanswered when it came.
    let group: Arc<Vec<Vec<u8>>> = Arc::new(
        [&s.low, &s.lower, &s.honest]
            .into_iter()
            .chain(&s.heads)
            .map(SignedObject::encode)
            .collect(),
    );
    type Got = Arc<Mutex<Vec<(Vec<Vec<u8>>, u64)>>>;
    let got: Got = Arc::default();
    let unanswered = Arc::new(AtomicU64::new(0));
    let server = {
        let (s3, got, unanswered) = (s3.clone(), got.clone(), unanswered.clone());
        tokio::spawn(async move {
            while let Ok(stream) = s3.accept_stream().await {
                let (got, unanswered, group) = (got.clone(), unanswered.clone(), group.clone());
                tokio::spawn(async move {
                    let Ok(req) = stream.read(Duration::from_secs(5)).await else {
                        return;
                    };
                    let resp = match req.request.op {
                        mm_node::trust::op::STATE_DELTA => page(vec![], ([3; 8], 0), false),
                        mm_node::trust::op::PUT_OBJECTS => {
                            let objects: Vec<Vec<u8>> = req
                                .request
                                .body
                                .get(0)
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|o| o.as_bytes().map(<[u8]>::to_vec))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if objects.iter().any(|o| group.contains(o)) {
                                let before = unanswered.fetch_add(1, SeqCst);
                                got.lock().unwrap().push((objects, before));
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                unanswered.fetch_sub(1, SeqCst);
                            }
                            Response::ok(Value::Null)
                        }
                        _ => Response::error(status::INTERNAL),
                    };
                    let _ = req.respond(&resp).await;
                });
            }
        })
    };
    let p3 = peer_id(&m, "n3");
    wait_for("n1 ready with n3", || {
        h1.trust_ready().unwrap().contains(&p3)
    })
    .await;
    let put = mm_node::trust::put_request(&[s.lower.encode()]);
    let resp = s3
        .call(&put, prio::AUTH, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(resp.is_ok());
    let has = |got: &[(Vec<Vec<u8>>, u64)], o: &SignedObject| {
        got.iter().position(|(b, _)| b.contains(&o.encode()))
    };
    wait_for("n3 gets the honest one", || {
        has(&got.lock().unwrap(), &s.honest).is_some()
    })
    .await;
    let got = got.lock().unwrap().clone();
    let (lower, last) = (has(&got, &s.lower), has(&got, &s.honest));
    assert!(lower.is_some() && lower < last, "{lower:?} {last:?}");
    let last = last.unwrap();
    assert_eq!(
        got[last].1, 0,
        "the honest one came while {} page(s) were unanswered",
        got[last].1
    );
    server.abort();
    tr.shutdown();
    n1.stop();
}

/// §9.4: a page that gets no answer after all its sends ends the push to
/// that peer, and its group is owed again. n3 answers nothing to op1's
/// Revocations: n1 sends it the first page of the group's turn twice
/// (`trust_push_sends`), never the next, which could otherwise overtake a
/// page the peer is still working on, and on a link that answers nothing
/// would hold each page's sends in turn; then, at each next turn the pace
/// gives the group, the turn again from its first page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_with_no_answer_ends_the_push() {
    let m = Mesh::new(40_953);
    let s = common::own_again(&m);
    let dir = tempfile::tempdir().unwrap();
    let mut initial = m.trust(&["n1", "n2", "n3", "n4"]);
    for x in &s.stmts {
        assert!(initial.insert(x.clone()).unwrap().is_stored());
    }
    let nt = open(&m, "n1", &dir.path().join("n1"), initial);
    nt.insert_own(s.honest.clone()).unwrap();
    let n2 = mm_admission::trust::Source::Peer(m.nodes["n2"].key.kid());
    for r in std::iter::once(&s.low).chain(&s.heads) {
        nt.insert_from(r.clone(), n2).unwrap();
    }
    let mut params = NodeParams::for_tests();
    params.trust_page_bytes = 1;
    params.trust_push_sends = 2;
    params.request_timeout = Duration::from_millis(400);
    params.backoff_base = Duration::from_millis(50);
    params.backoff_cap = Duration::from_millis(50);
    let n1 = start_with(&m, "n1", nt, vec![], params, Arc::new(SystemClock));
    let h1 = n1.handle.clone();
    let (tr, s3) = dial(&m, "n3", "n1", h1.local_addr().unwrap())
        .await
        .expect("n3 is allied");
    let group: Arc<Vec<Vec<u8>>> = Arc::new(
        [&s.low, &s.lower, &s.honest]
            .into_iter()
            .chain(&s.heads)
            .map(SignedObject::encode)
            .collect(),
    );
    // The pages of op1's Revocations n3 gets, each left unanswered.
    let got: Arc<Mutex<Vec<Vec<Vec<u8>>>>> = Arc::default();
    let server = {
        let (s3, got) = (s3.clone(), got.clone());
        tokio::spawn(async move {
            while let Ok(stream) = s3.accept_stream().await {
                let (got, group) = (got.clone(), group.clone());
                tokio::spawn(async move {
                    let Ok(req) = stream.read(Duration::from_secs(5)).await else {
                        return;
                    };
                    let resp = match req.request.op {
                        mm_node::trust::op::STATE_DELTA => page(vec![], ([3; 8], 0), false),
                        mm_node::trust::op::PUT_OBJECTS => {
                            let objects: Vec<Vec<u8>> = req
                                .request
                                .body
                                .get(0)
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|o| o.as_bytes().map(<[u8]>::to_vec))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if objects.iter().any(|o| group.contains(o)) {
                                got.lock().unwrap().push(objects);
                                tokio::time::sleep(Duration::from_secs(30)).await;
                            }
                            Response::ok(Value::Null)
                        }
                        _ => Response::error(status::INTERNAL),
                    };
                    let _ = req.respond(&resp).await;
                });
            }
        })
    };
    let p3 = peer_id(&m, "n3");
    wait_for("n1 ready with n3", || {
        h1.trust_ready().unwrap().contains(&p3)
    })
    .await;
    let put = mm_node::trust::put_request(&[s.lower.encode()]);
    let resp = s3
        .call(&put, prio::AUTH, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(resp.is_ok());
    wait_for("the turn sent again", || got.lock().unwrap().len() >= 4).await;
    let got = got.lock().unwrap().clone();
    assert!(
        got.iter().all(|p| *p == got[0]),
        "only the first page, again and again"
    );
    assert!(
        !got[0].contains(&s.honest.encode()),
        "the honest one goes last"
    );
    server.abort();
    tr.shutdown();
    n1.stop();
}

/// §9.4: what a push did not get through is owed again in the same
/// session, not only at the peer's next sync. n2 hands n1 one page: two
/// new nodes' NodeCerts, root endorsements, NodeKeys and PeerRecords, and
/// op4's chain with the lowest Revocation of op4 and a head that is open
/// (row 40 (d)). n1 pushes them on to n3 one object a page; n3 answers no
/// page for a while, so each push ends at its first page, then answers
/// every one. All of it reaches n3 while that session lasts: the rest from
/// the trust backlog, the PeerRecords at their pace, and the group's next
/// turn with its open head, though the head counted as sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_unanswered_page_drops_goes_once_the_peer_answers() {
    use mm_admission::object::{Revocation, revoke};
    // `peer_record_min_interval` of 1.5 s, so turns the pace holds back
    // come within the test.
    let mut m = Mesh::new_with(40_954, vec![(39, mm_admission::cbor::Value::Uint(1_500))]);
    for (i, n) in ["n5", "n6"].into_iter().enumerate() {
        let at = hlc(T0 + 100 + 10 * i as u64);
        m.add_node(n, "op1", &[], true, (T0 - 28 * DAY, T0 + 300 * DAY), at);
    }
    let o4 = &m.ops["op4"];
    let op4 = o4.key.kid();
    let key = SigningKey::from_seed(&o4.key.to_seed());
    let pending = |chain: &mut mm_admission::mint::Chain, at: u64| {
        mint::pending_admission(
            &key,
            chain,
            m.mesh,
            &m.nodes["n1"].cert,
            T0 + 7 * DAY,
            "p",
            hlc(at),
        )
        .unwrap()
    };
    let own_rev = |chain: &mut mm_admission::mint::Chain, lg: Oid, at: u64| {
        mint::revoke_chained(
            &key,
            chain,
            m.mesh,
            Revocation {
                subject: op4,
                subject_kind: revoke::OPERATOR,
                reason: revoke::COMPROMISE,
                effective: T0,
                last_good: Some(lg),
                evidence: vec![],
            },
            hlc(at),
        )
        .unwrap()
    };
    let mut lc = o4.chain.clone();
    let p = pending(&mut lc, T0 + 1);
    let low = own_rev(&mut lc, p.oid(), T0 + 2);
    // A head whose first link n1 never gets: open.
    let mut hc = o4.chain.clone();
    let _unsent = pending(&mut hc, T0 + 10);
    let top = pending(&mut hc, T0 + 11);
    let head = own_rev(&mut hc, top.oid(), T0 + 12);
    let mut batch: Vec<SignedObject> = Vec::new();
    for n in ["n5", "n6"] {
        let node = &m.nodes[n];
        batch.push(node.cert.clone());
        batch.extend(node.endorsements.iter().cloned());
        batch.push(node.keys.clone());
        batch.push(node.record.clone());
    }
    batch.extend([low.clone(), head.clone()]);
    // n1 holds the links the two name as `last_good`.
    let mut initial = m.trust(&["n1", "n2", "n3", "n4"]);
    for x in [p, top] {
        assert!(initial.insert(x).unwrap().is_stored());
    }
    let dir = tempfile::tempdir().unwrap();
    let nt = open(&m, "n1", &dir.path().join("n1"), initial);
    let mut params = NodeParams::for_tests();
    params.trust_page_bytes = 1;
    params.trust_push_sends = 2;
    params.request_timeout = Duration::from_millis(400);
    params.backoff_base = Duration::from_millis(50);
    params.backoff_cap = Duration::from_millis(50);
    let n1 = start_with(&m, "n1", nt, vec![], params, Arc::new(SystemClock));
    let h1 = n1.handle.clone();
    let t1 = h1.trust().unwrap();
    let addr = h1.local_addr().unwrap();
    let (tr3, s3) = dial(&m, "n3", "n1", addr).await.expect("n3 is allied");
    // What n3 got in PutObjects pages it answered; until `answer`, it
    // answers none.
    let answer = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unanswered = Arc::new(AtomicU64::new(0));
    let got: Arc<Mutex<BTreeSet<Vec<u8>>>> = Arc::default();
    let server3 = {
        let (s3, got) = (s3.clone(), got.clone());
        let (answer, unanswered) = (answer.clone(), unanswered.clone());
        tokio::spawn(async move {
            while let Ok(stream) = s3.accept_stream().await {
                let (got, answer, unanswered) = (got.clone(), answer.clone(), unanswered.clone());
                tokio::spawn(async move {
                    let Ok(req) = stream.read(Duration::from_secs(5)).await else {
                        return;
                    };
                    let resp = match req.request.op {
                        mm_node::trust::op::STATE_DELTA => page(vec![], ([3; 8], 0), false),
                        mm_node::trust::op::PUT_OBJECTS => {
                            if !answer.load(SeqCst) {
                                unanswered.fetch_add(1, SeqCst);
                                tokio::time::sleep(Duration::from_secs(60)).await;
                                return;
                            }
                            let objects = req
                                .request
                                .body
                                .get(0)
                                .and_then(Value::as_array)
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|o| o.as_bytes().map(<[u8]>::to_vec))
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            got.lock().unwrap().extend(objects);
                            Response::ok(Value::Null)
                        }
                        _ => Response::error(status::INTERNAL),
                    };
                    let _ = req.respond(&resp).await;
                });
            }
        })
    };
    let (tr2, s2) = dial(&m, "n2", "n1", addr).await.expect("n2 is allied");
    let server2 = fake(&s2, |_| async { page(vec![], ([2; 8], 0), false) });
    let (p2, p3) = (peer_id(&m, "n2"), peer_id(&m, "n3"));
    wait_for("n1 ready with n2 and n3", || {
        let r = h1.trust_ready().unwrap();
        r.contains(&p2) && r.contains(&p3)
    })
    .await;
    let encoded: Vec<Vec<u8>> = batch.iter().map(SignedObject::encode).collect();
    let resp = s2
        .call(
            &mm_node::trust::put_request(&encoded),
            prio::AUTH,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert!(resp.is_ok());
    for o in &batch {
        assert!(t1.contains(&o.oid()), "n1 stored {o:?}");
    }
    let (each, open) = t1.deciding_and_open((op4, op4));
    assert_eq!((each, open), (vec![low.oid()], vec![head.oid()]));
    // Every push to n3 ends at its first page (two sends, 400 ms each).
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(unanswered.load(SeqCst) > 0);
    assert!(got.lock().unwrap().is_empty());
    answer.store(true, SeqCst);
    let missing = || -> Vec<String> {
        let got = got.lock().unwrap();
        batch
            .iter()
            .filter(|o| !got.contains(&o.encode()))
            .map(|o| format!("{:?}", o.object_type()))
            .collect()
    };
    for _ in 0..200 {
        if missing().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(missing().is_empty(), "n3 never got {:?}", missing());
    assert!(!s3.is_closed(), "in the same session");
    assert!(h1.trust_ready().unwrap().contains(&p3));
    server2.abort();
    server3.abort();
    tr2.shutdown();
    tr3.shutdown();
    n1.stop();
}
