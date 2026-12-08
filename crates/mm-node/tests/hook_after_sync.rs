//! With a trust store, session hooks (discovery's op 13, design §7.3) wait
//! for the session's trust sync (Ready, §8.6, §9.4): a hooked op asked
//! for before then is answered BUSY without reaching the hook, and the
//! hook hears of the session only once it is Ready. A key handed on
//! earlier could reach a node whose revocation the sync was bringing.
//!
//! On a Ready session a hooked op also waits until the node holds what
//! the asking peer's trust log held when it asked: a revocation's eager
//! push goes once, and may be lost or overtaken by the op.

use crate::{common, trust_common};

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{Mesh, kid_of};
use mm_admission::ids::{Kid, Oid};
use mm_admission::net::system_clock;
use mm_net::rpc::{op, status};
use mm_net::{
    EndpointSettings, LinkClass, LinkEstimate, PeerId, Request, Response, Session,
    SharedSecretTrust, Transport, Value,
};
use mm_node::trust::{NodeTrust, op as trust_op};
use mm_node::{
    Node, NodeConfig, NodeHandle, NodeParams, PeerAddr, SessionHook, Spawner, SystemClock,
    TestCodec,
};
use trust_common::revoke_n3;

const SECRET: [u8; 32] = [0x42; 32];
const HOOK_MARK: u64 = 0x4b;

#[derive(Debug, Default)]
struct Probe {
    sessions: Mutex<Vec<Session>>,
    served: Mutex<u64>,
    /// A trust object to look for in the hook's node's store, and that
    /// store: each op 13 served records whether the object was held then.
    watch: Mutex<Option<(NodeTrust, Oid)>>,
    held_when_served: Mutex<Vec<bool>>,
}

impl SessionHook for Probe {
    fn ops(&self) -> &[u64] {
        &[op::DISCOVERY_KEY]
    }
    fn serve(&self, _peer: PeerId, _req: &Request) -> Response {
        *self.served.lock().unwrap() += 1;
        if let Some((nt, oid)) = &*self.watch.lock().unwrap() {
            self.held_when_served.lock().unwrap().push(nt.contains(oid));
        }
        Response::ok(Value::Uint(HOOK_MARK))
    }
    fn session_up(&self, s: &Session) {
        self.sessions.lock().unwrap().push(s.clone());
    }
}

impl Probe {
    fn first(&self) -> Option<Session> {
        self.sessions.lock().unwrap().first().cloned()
    }
}

fn start(
    m: &Mesh,
    name: &str,
    dir: &std::path::Path,
    hook: Arc<Probe>,
    params: NodeParams,
) -> (NodeHandle, std::net::SocketAddr, PeerId) {
    let me = PeerId(kid_of(&m.nodes[name].key).0);
    let mesh_id = *m.mesh.as_bytes();
    let nt = NodeTrust::open(&dir.join(name), m.genesis_trust()).unwrap();
    nt.set_clock(system_clock());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let mut config = NodeConfig::new(name, me, dir.join(name));
    config.mesh_id = mesh_id;
    config.params = params;
    config.hooks = vec![hook];
    config.trust = Some(nt);
    let spawner: Spawner = Arc::new(|f| {
        tokio::spawn(f);
    });
    let h = Node::start(
        config,
        socket,
        Arc::new(SharedSecretTrust::new(me, mesh_id, SECRET)),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        spawner,
    )
    .unwrap();
    (h, addr, me)
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..1000 {
        if let Some(t) = f() {
            return t;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn ready(h: &NodeHandle) -> u64 {
    h.stats().unwrap().sessions_ready
}

/// Waits until `h` lists its session with `peer` as Ready, as its trust
/// pushes need. A hook hears of a session just before that (so an op 13
/// held for Ready finds the hook told), so the hook alone is not enough.
async fn listed_ready(h: &NodeHandle, peer: PeerId) {
    until("the session to be listed Ready", || {
        h.trust_ready().unwrap().contains(&peer).then_some(())
    })
    .await;
}

/// B is Ready at once; A's trust sync is held back 3 s, and its op 13
/// waits 0.5 s for it. B asks A for op 13 while A is still Syncing: BUSY,
/// and A's hook neither served it nor heard of the session. Once A is
/// Ready, its hook hears of the session and op 13 reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn op13_and_session_up_wait_for_the_trust_sync() {
    let m = Mesh::new(31);
    let dir = tempfile::tempdir().unwrap();
    let (a_hook, b_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    let slow = NodeParams {
        trust_sync_delay: Duration::from_secs(3),
        request_timeout: Duration::from_secs(1),
        ..NodeParams::for_tests()
    };
    let (a, _, _) = start(&m, "n1", dir.path(), a_hook.clone(), slow);
    let (b, b_addr, b_id) = start(
        &m,
        "n2",
        dir.path(),
        b_hook.clone(),
        NodeParams::for_tests(),
    );
    a.add_peer(PeerAddr {
        id: b_id,
        name: "n2".into(),
        addr: b_addr,
        link_rate_kbps: None,
    })
    .unwrap();

    let s = until("B's session to be Ready", || b_hook.first()).await;
    assert!(ready(&b) >= 1);
    assert_eq!(ready(&a), 0, "A's trust sync is held back");
    assert!(
        a_hook.first().is_none(),
        "A's hook heard of a Syncing session"
    );
    let req = Request::new(op::DISCOVERY_KEY, Value::Null);
    let r = s.call(&req, 0, Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        r.status,
        status::BUSY,
        "A served op 13 before its trust sync"
    );
    assert_eq!(*a_hook.served.lock().unwrap(), 0);
    assert!(a_hook.first().is_none());

    until("A's hook to hear of the session", || a_hook.first()).await;
    assert!(ready(&a) >= 1, "A's hook heard of the session before Ready");
    let r = s.call(&req, 0, Duration::from_secs(5)).await.unwrap();
    assert_eq!((r.status, r.body), (status::OK, Value::Uint(HOOK_MARK)));
    assert_eq!(*a_hook.served.lock().unwrap(), 1);
}

fn op13() -> Request {
    Request::new(op::DISCOVERY_KEY, Value::Null)
}

/// n1 and n2 Ready with each other; n1 stores n3's Revocation, whose
/// eager push to n2 `n1_params` loses or holds back, then asks n2 for op
/// 13 at once. n2's hook must already hold the Revocation when it serves
/// the op: a key n1 made after storing it would otherwise be handed on by
/// n2 to n3, still allied in n2's eyes.
async fn revocation_then_op13(n1_params: NodeParams) {
    let mut m = Mesh::new(33);
    let rev = revoke_n3(&mut m);
    let oid = rev.oid();
    let dir = tempfile::tempdir().unwrap();
    let (n1_hook, n2_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    let (n1, _, _) = start(&m, "n1", dir.path(), n1_hook.clone(), n1_params);
    let (n2, n2_addr, n2_id) = start(
        &m,
        "n2",
        dir.path(),
        n2_hook.clone(),
        NodeParams::for_tests(),
    );
    n1.add_peer(PeerAddr {
        id: n2_id,
        name: "n2".into(),
        addr: n2_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    let s = until("n1's session with n2 to be Ready", || n1_hook.first()).await;
    until("n2 Ready too", || n2_hook.first()).await;
    listed_ready(&n1, n2_id).await;
    let n2_trust = n2.trust().unwrap();
    *n2_hook.watch.lock().unwrap() = Some((n2_trust.clone(), oid));

    n1.insert_trust(rev).unwrap();
    assert_eq!(n1.stats().unwrap().trust_pushes, 1, "n1 pushed it to n2");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !n2_trust.contains(&oid),
        "the push was neither lost nor held back: nothing was tested"
    );
    let r = s.call(&op13(), 0, Duration::from_secs(10)).await.unwrap();
    assert_eq!((r.status, r.body), (status::OK, Value::Uint(HOOK_MARK)));
    assert_eq!(
        *n2_hook.held_when_served.lock().unwrap(),
        vec![true],
        "n2's hook served op 13 before n2 held the Revocation n1 held when it asked"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn op13_on_a_ready_session_waits_for_a_lost_revocation() {
    revocation_then_op13(NodeParams {
        trust_push_drops: u32::MAX,
        ..NodeParams::for_tests()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn op13_on_a_ready_session_waits_for_a_delayed_revocation() {
    revocation_then_op13(NodeParams {
        trust_push_delay: Duration::from_secs(5),
        ..NodeParams::for_tests()
    })
    .await;
}

/// How a bare peer answers n2's StateDeltas after the first, which it
/// answers from its own copy of the log so that n2's trust sync ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Later {
    /// Never.
    Never,
    /// With a page that says there is more without moving on (§9.4).
    Stalled,
    /// Truly, but a page with objects in it only after 3 s, as a slow
    /// link would carry it; an empty page at once.
    Slow,
}

/// A bare transport posing as n3, Ready with n2 at `n2_addr`, that
/// answers n2's later StateDeltas as `later` says. Returns its session,
/// its log, and the count of StateDeltas it was asked.
async fn bare_n3(
    m: &Mesh,
    dir: &std::path::Path,
    n2: &NodeHandle,
    n2_addr: std::net::SocketAddr,
    n2_id: PeerId,
    later: Later,
) -> (Transport, Session, NodeTrust, Arc<Mutex<u32>>) {
    let n3_id = PeerId(kid_of(&m.nodes["n3"].key).0);
    let n3_log = NodeTrust::open(&dir.join("n3"), m.genesis_trust()).unwrap();
    n3_log.set_clock(system_clock());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tr = Transport::new(
        socket,
        EndpointSettings::new(mm_net::ALPN),
        Arc::new(SharedSecretTrust::new(n3_id, *m.mesh.as_bytes(), SECRET)),
        7,
    )
    .unwrap();
    let link = LinkClass::classify(&LinkEstimate {
        srtt: None,
        bw_kbps: None,
        loss: None,
    })
    .settings();
    let s = tr.dial(n2_addr, n2_id, link).await.unwrap();
    let deltas = Arc::new(Mutex::new(0u32));
    {
        let (s, deltas, n3_log) = (s.clone(), deltas.clone(), n3_log.clone());
        let n2_kid = Kid(n2_id.0);
        tokio::spawn(async move {
            while let Ok(stream) = s.accept_stream().await {
                let Ok(req) = stream.read(Duration::from_secs(10)).await else {
                    continue;
                };
                if req.request.op != trust_op::STATE_DELTA {
                    continue;
                }
                let first = {
                    let mut d = deltas.lock().unwrap();
                    *d += 1;
                    *d == 1
                };
                let mut resp = n3_log
                    .serve(n2_kid, &req.request, 12 * 1024)
                    .unwrap()
                    .response;
                let full =
                    mm_node::trust::parse_delta(&resp).is_some_and(|d| !d.objects.is_empty());
                if first || (later == Later::Slow && !full) {
                    let _ = req.respond(&resp).await;
                } else if later == Later::Slow {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        let _ = req.respond(&resp).await;
                    });
                } else if later == Later::Stalled {
                    // n2 asks from its bookmark, the end of this log, so
                    // the page ends there too: "more" there is a stall.
                    if let Value::Map(entries) = &mut resp.body {
                        for (k, v) in entries.iter_mut() {
                            if *k == Value::Uint(2) {
                                *v = Value::Bool(true);
                            }
                        }
                    }
                    let _ = req.respond(&resp).await;
                } else {
                    // Never answered: held open until the test ends.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        drop(req);
                    });
                }
            }
        });
    }
    until("n2 Ready with the bare n3", || {
        n2.trust_ready().unwrap().contains(&n3_id).then_some(())
    })
    .await;
    (tr, s, n3_log, deltas)
}

/// n1 and n2 Ready with each other, n2 with `n2_params`.
async fn n1_and_n2(
    m: &Mesh,
    dir: &std::path::Path,
    n2_params: NodeParams,
) -> (
    Arc<Probe>,
    NodeHandle,
    std::net::SocketAddr,
    PeerId,
    Session,
) {
    let (n1_hook, n2_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    let (n1, _, _) = start(m, "n1", dir, n1_hook.clone(), NodeParams::for_tests());
    let (n2, n2_addr, n2_id) = start(m, "n2", dir, n2_hook.clone(), n2_params);
    n1.add_peer(PeerAddr {
        id: n2_id,
        name: "n2".into(),
        addr: n2_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    let honest = until("n1's session with n2 to be Ready", || n1_hook.first()).await;
    (n2_hook, n2, n2_addr, n2_id, honest)
}

/// A peer slow to answer the catch-up delays only its own op 13. A bare
/// n3 answers n2's trust sync, so its session is Ready, and then never
/// answers a StateDelta again: its op 13s get BUSY after half n2's
/// request timeout, without reaching the hook, while n1's op 13, asked at
/// the same moment, is served at once. Its three op 13s make n2 ask it
/// for one catch-up, not three: one runs per session at a time.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_stalls_the_catch_up_delays_only_its_own_op13() {
    let m = Mesh::new(34);
    let dir = tempfile::tempdir().unwrap();
    let n2_params = NodeParams {
        request_timeout: Duration::from_secs(4),
        ..NodeParams::for_tests()
    };
    let (n2_hook, n2, n2_addr, n2_id, honest) = n1_and_n2(&m, dir.path(), n2_params).await;
    let (tr, rogue, _, deltas) = bare_n3(&m, dir.path(), &n2, n2_addr, n2_id, Later::Never).await;
    let served_before = *n2_hook.served.lock().unwrap();

    let t0 = Instant::now();
    let op13_at = |s: Session| async move {
        let r = s.call(&op13(), 0, Duration::from_secs(10)).await.unwrap();
        (r.status, t0.elapsed())
    };
    let (a, b, c, prompt) = tokio::join!(
        op13_at(rogue.clone()),
        op13_at(rogue.clone()),
        op13_at(rogue.clone()),
        op13_at(honest.clone()),
    );
    for stalled in [a, b] {
        assert_eq!(stalled.0, status::BUSY, "the stalling peer's op 13");
    }
    let stalled = c;
    assert_eq!(prompt.0, status::OK, "n1's op 13");
    assert!(
        prompt.1 < Duration::from_secs(1),
        "n1's op 13 waited on the stalling peer: {:?}",
        prompt.1
    );
    assert_eq!(stalled.0, status::BUSY, "the stalling peer's op 13");
    assert!(
        stalled.1 >= Duration::from_millis(1900) && stalled.1 < Duration::from_secs(3),
        "BUSY after half n2's request timeout, not {:?}",
        stalled.1
    );
    assert_eq!(
        *deltas.lock().unwrap(),
        2,
        "n2 asked the stalling peer for its sync and one catch-up"
    );
    assert_eq!(
        *n2_hook.served.lock().unwrap(),
        served_before + 1,
        "only n1's op 13 reached the hook"
    );
    rogue.close(0, b"");
    tr.shutdown();
}

/// A peer whose catch-up page breaks the sync's rules (§9.4: "more"
/// without moving on) is closed, as it would be during the sync, and its
/// op 13 never reaches the hook.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_whose_catch_up_stalls_is_closed() {
    let m = Mesh::new(35);
    let dir = tempfile::tempdir().unwrap();
    let (n2_hook, n2, n2_addr, n2_id, _) = n1_and_n2(&m, dir.path(), NodeParams::for_tests()).await;
    let (tr, rogue, _, deltas) = bare_n3(&m, dir.path(), &n2, n2_addr, n2_id, Later::Stalled).await;
    let served_before = *n2_hook.served.lock().unwrap();

    let r = rogue.call(&op13(), 0, Duration::from_secs(10)).await;
    assert!(
        r.as_ref().is_err() || r.as_ref().is_ok_and(|r| r.status == status::BUSY),
        "op 13 of a peer that broke the catch-up: {r:?}"
    );
    tokio::time::timeout(Duration::from_secs(5), rogue.closed())
        .await
        .expect("n2 closed the session");
    assert!(*deltas.lock().unwrap() >= 2, "n2 asked it to catch up");
    assert_eq!(*n2_hook.served.lock().unwrap(), served_before);
    tr.shutdown();
}

/// A catch-up page slower than the wait for it still lands: the pull runs
/// on after its op 13 got BUSY, so the next op 13 finds n2 level and is
/// served at once. Cut at the wait, as first built, it was asked for
/// again from the same place every time and never landed.
#[tokio::test(flavor = "multi_thread")]
async fn a_catch_up_slower_than_its_wait_still_lands_and_the_next_op13_is_served() {
    let m = Mesh::new(36);
    let dir = tempfile::tempdir().unwrap();
    let n2_params = NodeParams {
        request_timeout: Duration::from_secs(4),
        ..NodeParams::for_tests()
    };
    let (n2_hook, n2, n2_addr, n2_id, _) = n1_and_n2(&m, dir.path(), n2_params).await;
    let (tr, slow, n3_log, _) = bare_n3(&m, dir.path(), &n2, n2_addr, n2_id, Later::Slow).await;
    // Something new in the bare n3's log, for n2 to catch up on.
    let n4 = &m.nodes["n4"];
    for o in std::iter::once(&n4.cert).chain(&n4.endorsements) {
        n3_log.insert(o.clone()).unwrap();
    }
    let new = n4.cert.oid();
    let n2_trust = n2.trust().unwrap();
    assert!(!n2_trust.contains(&new));
    let served_before = *n2_hook.served.lock().unwrap();

    let t0 = Instant::now();
    let first = slow
        .call(&op13(), 0, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(
        first.status,
        status::BUSY,
        "the page takes 3 s, the wait 2 s"
    );
    until("the page to land", || n2_trust.contains(&new).then_some(())).await;
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let second = slow
        .call(&op13(), 0, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(
        (second.status, second.body),
        (status::OK, Value::Uint(HOOK_MARK)),
        "the second op 13, with n2 level"
    );
    assert_eq!(*n2_hook.served.lock().unwrap(), served_before + 1);
    slow.close(0, b"");
    tr.shutdown();
}

/// What n1's trust set holds but its log does not yet (as when its
/// authenticator stored a revocation that a refused peer's credentials
/// resolved) is logged before n1 serves a StateDelta, so n2's catch-up
/// before op 13 still brings it.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_not_yet_logged_still_comes_before_op13() {
    let mut m = Mesh::new(37);
    let rev = revoke_n3(&mut m);
    let oid = rev.oid();
    let dir = tempfile::tempdir().unwrap();
    let (n1_hook, n2_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    // n1's own loop would log it within its check interval: not here.
    let n1_params = NodeParams {
        trust_check_interval: Duration::from_secs(600),
        ..NodeParams::for_tests()
    };
    let (n1, _, _) = start(&m, "n1", dir.path(), n1_hook.clone(), n1_params);
    let (n2, n2_addr, n2_id) = start(
        &m,
        "n2",
        dir.path(),
        n2_hook.clone(),
        NodeParams::for_tests(),
    );
    n1.add_peer(PeerAddr {
        id: n2_id,
        name: "n2".into(),
        addr: n2_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    let s = until("n1's session with n2 to be Ready", || n1_hook.first()).await;
    until("n2 Ready too", || n2_hook.first()).await;
    let n2_trust = n2.trust().unwrap();
    *n2_hook.watch.lock().unwrap() = Some((n2_trust.clone(), oid));

    // Into n1's set behind its store's back, as the authenticator does.
    let n1_trust = n1.trust().unwrap();
    assert!(
        n1_trust
            .set()
            .write()
            .unwrap()
            .insert(rev)
            .unwrap()
            .is_stored()
    );
    assert_eq!(n1.stats().unwrap().trust_pushes, 0, "nothing pushed it");
    let r = s.call(&op13(), 0, Duration::from_secs(10)).await.unwrap();
    assert_eq!((r.status, r.body), (status::OK, Value::Uint(HOOK_MARK)));
    assert_eq!(
        *n2_hook.held_when_served.lock().unwrap(),
        vec![true],
        "n2's hook served op 13 before n2 held the revocation in n1's set"
    );
}

/// A push of trust objects that gets no answer is sent again (§9.4, row
/// 37): n1's first send of n3's revocation to n2 is lost, and n2 still
/// gets it, with no op 13 or new session to pull it.
#[tokio::test(flavor = "multi_thread")]
async fn a_trust_push_that_got_no_answer_is_sent_again() {
    let mut m = Mesh::new(38);
    let rev = revoke_n3(&mut m);
    let oid = rev.oid();
    let dir = tempfile::tempdir().unwrap();
    let (n1_hook, n2_hook) = (Arc::new(Probe::default()), Arc::new(Probe::default()));
    let n1_params = NodeParams {
        trust_push_drops: 1,
        ..NodeParams::for_tests()
    };
    let (n1, _, _) = start(&m, "n1", dir.path(), n1_hook.clone(), n1_params);
    let (n2, n2_addr, n2_id) = start(
        &m,
        "n2",
        dir.path(),
        n2_hook.clone(),
        NodeParams::for_tests(),
    );
    n1.add_peer(PeerAddr {
        id: n2_id,
        name: "n2".into(),
        addr: n2_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    until("n1's session with n2 to be Ready", || n1_hook.first()).await;
    until("n2 Ready too", || n2_hook.first()).await;
    listed_ready(&n1, n2_id).await;
    let n2_trust = n2.trust().unwrap();
    n1.insert_trust(rev).unwrap();
    until("n2 to get the revocation", || {
        n2_trust.contains(&oid).then_some(())
    })
    .await;
    assert_eq!(*n2_hook.served.lock().unwrap(), 0, "no op 13 brought it");
}
