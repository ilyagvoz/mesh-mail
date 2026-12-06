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
    Clock, Node, NodeConfig, NodeHandle, NodeParams, NodeTrust, PeerAddr, Spawner, SystemClock,
    TestCodec,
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
    let a = Arc::new(auth(m, name, nt.set()));
    let dir = nt.data_dir();
    let mut config = NodeConfig::new(name, peer_id(m, name), dir);
    config.mesh_id = m.mesh.0;
    config.params = params;
    config.peers = peers;
    config.trust = Some(nt);
    let tasks = Tasks::default();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let handle = Node::start(
        config,
        socket,
        a,
        Arc::new(TestCodec),
        clock,
        tasks.spawner(),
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
