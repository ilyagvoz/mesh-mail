//! [`AlliedAuthenticator`] as mm-net's `Authenticator`, over real QUIC
//! connections built with mm-net's own TLS setup: allied nodes and the
//! joiner are admitted; a rogue is refused before the responder writes a
//! byte; a revoked node gets its status code, also where its revocation
//! waited for its signer (§19.3 rogue (e)); and the dialer follows §8.4.

use crate::common;

use std::sync::{Arc, RwLock};

use common::{DAY, Mesh, SYNCED, T0, hlc};
use mm_admission::auth::Mode;
use mm_admission::mint;
use mm_admission::net::{AlliedAuthenticator, Clock};
use mm_admission::object::{Revocation, SignedObject, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::{NodeStatus, TrustSet};
use mm_net::auth::{AuthError, Authenticated, Authenticator};
use mm_net::{PeerId, tls};

fn at_t0() -> Clock {
    Arc::new(|| (T0, SYNCED))
}

/// A node that dials in mode 4 until it learns a peer holds its NodeCert.
fn node_auth(m: &Mesh, name: &str, trust: TrustSet) -> AlliedAuthenticator {
    let n = &m.nodes[name];
    AlliedAuthenticator::new(
        SigningKey::from_seed(&n.key.to_seed()),
        vec![n.hs.clone()],
        m.kit_for(name, &[]).bundle(),
        Arc::new(RwLock::new(trust)),
        at_t0(),
    )
}

/// A node that knows every other node holds its NodeCert: mode 1.
fn node_auth_mode1(m: &Mesh, name: &str, trust: TrustSet) -> AlliedAuthenticator {
    let a = node_auth(m, name, trust);
    for n in m.nodes.values() {
        a.note_cert_held(PeerId(n.key.kid().0));
    }
    a
}

fn peer(m: &Mesh, name: &str) -> PeerId {
    PeerId(m.nodes[name].key.kid().0)
}

/// Runs one connection: `client` dials `server`, expecting `expected`.
async fn connect(
    server: &AlliedAuthenticator,
    client: &AlliedAuthenticator,
    expected: PeerId,
) -> (
    Result<Authenticated, AuthError>,
    Result<Authenticated, AuthError>,
) {
    let srv = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(tls::server_crypto(mm_net::ALPN).unwrap()),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = srv.local_addr().unwrap();
    let mut cli = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    cli.set_default_client_config(quinn::ClientConfig::new(
        tls::client_crypto(mm_net::ALPN).unwrap(),
    ));
    let accept = async {
        let conn = srv.accept().await.unwrap().await.unwrap();
        let r = server.respond(&conn).await.map(|r| Authenticated {
            peer: r.peer,
            stated_kbps: r.stated_kbps,
            peer_hello: r.peer_hello,
        });
        if r.is_err() {
            conn.close(0x10u32.into(), b"");
        }
        (r, conn)
    };
    let dial = async {
        let conn = cli.connect(addr, tls::SERVER_NAME).unwrap().await.unwrap();
        client.initiate(&conn, expected).await
    };
    let ((r, conn), i) = tokio::join!(accept, dial);
    drop(conn);
    (r, i)
}

#[tokio::test]
async fn genesis_nodes_admit_each_other() {
    let m = Mesh::new(70);
    let n1 = node_auth_mode1(&m, "n1", m.genesis_trust());
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    assert_eq!(n1.local_id(), peer(&m, "n1"));
    let (r, i) = connect(&n2, &n1, peer(&m, "n2")).await;
    assert_eq!(r.unwrap().peer, peer(&m, "n1"));
    assert_eq!(i.unwrap().peer, peer(&m, "n2"));
}

/// A Hello source that reports whether its node's trust set was free when
/// the Hello was built: it may take locks of its own (discovery's state),
/// and the trust set must not be held then, or a queued trust writer and
/// discovery's own order close a cycle (pull request #33's review).
fn hello_reporting_the_trust_lock(a: &AlliedAuthenticator) -> Arc<std::sync::Mutex<Vec<bool>>> {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (trust, out) = (a.trust(), seen.clone());
    a.set_hello(Arc::new(move || {
        // A held read lock never lets a writer in; another task's brief
        // read may, so try for a while before calling the lock held.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let free = loop {
            if trust.try_write().is_ok() {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        out.lock().unwrap().push(free);
        mm_admission::cbor::Value::Map(Vec::new())
    }));
    seen
}

#[tokio::test]
async fn the_hello_is_built_while_the_trust_set_is_free_on_both_sides() {
    let m = Mesh::new(78);
    let n1 = node_auth_mode1(&m, "n1", m.genesis_trust());
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    let initiator = hello_reporting_the_trust_lock(&n1);
    let responder = hello_reporting_the_trust_lock(&n2);
    let (r, i) = connect(&n2, &n1, peer(&m, "n2")).await;
    assert!(r.is_ok() && i.is_ok(), "{r:?} {i:?}");
    assert_eq!(*initiator.lock().unwrap(), [true], "initiator's Hello");
    assert_eq!(*responder.lock().unwrap(), [true], "responder's Hello");
}

/// Hello key 2 (§8.4, §14.6, row 44): each side states the rate at which
/// it receives from the other, in its Hello to that peer, and the other
/// gets it with the peer's proof. A side with no estimate states none.
#[tokio::test]
async fn each_side_states_its_receive_rate_from_the_other_in_its_hello() {
    let m = Mesh::new(79);
    let n1 = node_auth_mode1(&m, "n1", m.genesis_trust());
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    let (p1, p2) = (peer(&m, "n1"), peer(&m, "n2"));
    // n1 receives from n2 at 9 kbit/s; it knows no rate for anyone else.
    n1.set_link_rate(Arc::new(move |k: &mm_admission::Kid| {
        (k.0 == p2.0).then_some(9)
    }));
    // n1 dials n2, and states it as the initiator; n2 states none.
    let (r, i) = connect(&n2, &n1, p2).await;
    let (r, i) = (r.unwrap(), i.unwrap());
    assert_eq!(r.stated_kbps, Some(9), "n2 hears n1, dialling, state 9");
    assert_eq!(i.stated_kbps, None, "n2 states none");
    // The other way round: n2 dials n1, which states it as the responder.
    n2.set_link_rate(Arc::new(move |k: &mm_admission::Kid| {
        (k.0 == p1.0).then_some(40)
    }));
    let (r, i) = connect(&n1, &n2, p1).await;
    let (r, i) = (r.unwrap(), i.unwrap());
    assert_eq!(r.stated_kbps, Some(40), "n1 hears n2, dialling, state 40");
    assert_eq!(i.stated_kbps, Some(9), "n2 hears n1, responding, state 9");
    // The Hello keeps its other keys, in order.
    let hello = mm_admission::cbor::Value::map([(7, mm_admission::cbor::Value::Uint(3))]);
    let with = mm_admission::auth::with_stated_rate(hello.clone(), Some(12));
    assert_eq!(mm_admission::auth::stated_rate(&with), Some(12));
    assert_eq!(
        mm_admission::auth::with_stated_rate(with, None),
        hello,
        "no rate, no key 2"
    );
}

#[tokio::test]
async fn the_joiner_is_admitted_and_its_certificate_stored() {
    let m = Mesh::new(71);
    let kit = m.kit_for("n4", &["n2"]);
    let mut kit_trust = kit.trust_set().unwrap();
    kit_trust.insert(m.nodes["n4"].keys.clone()).unwrap();
    let n4 = node_auth(&m, "n4", kit_trust);
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    let n4_id = m.nodes["n4"].key.kid();
    let before = n2.trust().read().unwrap().len();
    let (r, i) = connect(&n2, &n4, peer(&m, "n2")).await;
    assert_eq!(r.unwrap().peer, peer(&m, "n4"));
    assert!(i.is_ok());
    let t = n2.trust();
    let t = t.read().unwrap();
    assert!(t.len() > before, "the joiner's bundle was stored");
    assert!(t.judge(T0, SYNCED).node(&n4_id).is_allied());
}

#[tokio::test]
async fn a_rogue_is_refused_and_hears_nothing() {
    let m = Mesh::new(72);
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    // The joiner's bundle, stolen by a node with its own key.
    let kit = m.kit_for("n4", &["n2"]);
    let mut rng = SeededRng::new(720);
    let rogue = AlliedAuthenticator::new(
        SigningKey::generate(&mut rng),
        vec![m.nodes["n4"].hs.clone()],
        kit.bundle(),
        Arc::new(RwLock::new(kit.trust_set().unwrap())),
        at_t0(),
    );
    let before = n2.trust().read().unwrap().len();
    let (r, i) = connect(&n2, &rogue, peer(&m, "n2")).await;
    assert!(matches!(r, Err(AuthError::Refused(_))), "{r:?}");
    // The responder wrote nothing: the rogue's read ends with the close.
    assert!(i.is_err());
    assert_eq!(n2.trust().read().unwrap().len(), before, "nothing stored");
}

#[tokio::test]
async fn a_revoked_node_gets_its_status_code() {
    let m = Mesh::new(73);
    let mut t2 = m.genesis_trust();
    let n3 = m.nodes["n3"].key.kid();
    let rev = mint::revoke_self(
        &m.nodes["n3"].key,
        m.mesh,
        Revocation {
            subject: n3,
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0 - 1000,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 - 1000),
    )
    .unwrap();
    assert!(t2.insert(rev).unwrap().is_stored());
    let n2 = node_auth_mode1(&m, "n2", t2);
    let n3a = node_auth_mode1(&m, "n3", m.genesis_trust());
    let (r, i) = connect(&n2, &n3a, peer(&m, "n2")).await;
    assert!(matches!(r, Err(AuthError::Status(0x11))), "{r:?}");
    assert!(i.is_err());
}

#[tokio::test]
async fn dialling_a_node_that_is_not_allied_sends_nothing() {
    let m = Mesh::new(74);
    let n1 = node_auth_mode1(&m, "n1", m.genesis_trust());
    let n2 = node_auth_mode1(&m, "n2", m.genesis_trust());
    // n1 expects a node it has never heard of: it refuses to dial.
    let stranger = PeerId([9; 32]);
    let (r, i) = connect(&n2, &n1, stranger).await;
    assert!(matches!(i, Err(AuthError::Refused(_))), "{i:?}");
    assert!(r.is_err());
}

/// Through mm-net's own `Transport`, as a node runs it: the session layer
/// closes a refused rogue with 0x10 after its random wait, and a revoked
/// node with 0x11.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mm_net_transport_admits_allies_and_refuses_rogues() {
    use mm_net::session::{AdmitError, DialError, EndpointSettings, Transport};
    use mm_net::{LinkClass, rpc::close};

    let m = Mesh::new(75);
    let transport = |auth: AlliedAuthenticator, seed| {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        Arc::new(
            Transport::new(
                socket,
                EndpointSettings::new(mm_net::ALPN),
                Arc::new(auth),
                seed,
            )
            .unwrap(),
        )
    };
    let mut t2 = m.genesis_trust();
    let n3 = m.nodes["n3"].key.kid();
    let rev = mint::revoke_self(
        &m.nodes["n3"].key,
        m.mesh,
        Revocation {
            subject: n3,
            subject_kind: revoke::NODE,
            reason: revoke::MISBEHAVIOUR,
            effective: T0 - 1000,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 - 1000),
    )
    .unwrap();
    t2.insert(rev).unwrap();
    let server = transport(node_auth_mode1(&m, "n2", t2), 1);
    let addr = server.local_addr().unwrap();
    let srv = server.clone();
    let admits = tokio::spawn(async move {
        let mut out = Vec::new();
        for _ in 0..3 {
            let inc = srv.incoming().await.unwrap();
            out.push(srv.admit(inc).await);
        }
        out
    });

    // An ally.
    let n1 = transport(node_auth_mode1(&m, "n1", m.genesis_trust()), 2);
    let s = n1
        .dial(addr, peer(&m, "n2"), LinkClass::Lan.settings())
        .await
        .expect("ally admitted");
    assert_eq!(s.peer(), peer(&m, "n2"));

    // A rogue with the joiner's stolen bundle.
    let kit = m.kit_for("n4", &["n2"]);
    let mut rng = SeededRng::new(750);
    let rogue = transport(
        AlliedAuthenticator::new(
            SigningKey::generate(&mut rng),
            vec![m.nodes["n4"].hs.clone()],
            kit.bundle(),
            Arc::new(RwLock::new(kit.trust_set().unwrap())),
            at_t0(),
        ),
        3,
    );
    let started = std::time::Instant::now();
    let r = rogue
        .dial(addr, peer(&m, "n2"), LinkClass::Lan.settings())
        .await;
    assert!(matches!(r, Err(DialError::Auth(_))), "{r:?}");
    assert!(started.elapsed() >= std::time::Duration::from_millis(190));

    // A revoked node.
    let n3a = transport(node_auth_mode1(&m, "n3", m.genesis_trust()), 4);
    let r = n3a
        .dial(addr, peer(&m, "n2"), LinkClass::Lan.settings())
        .await;
    assert!(r.is_err());

    let out = admits.await.unwrap();
    assert_eq!(out[0].as_ref().unwrap().peer(), peer(&m, "n1"));
    assert!(
        matches!(out[1], Err(AdmitError::Auth(AuthError::Refused(_)))),
        "{:?}",
        out[1]
    );
    assert!(
        matches!(
            out[2],
            Err(AdmitError::Auth(AuthError::Status(close::REVOKED)))
        ),
        "{:?}",
        out[2]
    );
}

/// op4 revokes n4 (key compromise), before n5 joins.
fn op4_revokes_n4(m: &Mesh) -> SignedObject {
    let op4 = &m.ops["op4"];
    mint::revoke_chained(
        &op4.key,
        &mut op4.chain.clone(),
        m.mesh,
        Revocation {
            subject: m.nodes["n4"].key.kid(),
            subject_kind: revoke::NODE,
            reason: revoke::COMPROMISE,
            effective: T0 - DAY / 2,
            last_good: None,
            evidence: vec![],
        },
        hlc(T0 - DAY / 2),
    )
    .unwrap()
}

/// The revoked n4 (its thief) dials a node n5 that joined after the
/// revocation, in joiner mode. `full_kit`: n5's kit carries the revocation
/// with the certificates that resolve its signer (§6.7 key 7); otherwise
/// only the revocation, which then waits at n5 (the review's probe).
async fn revoked_node_dials_a_newer_node(seed: u64, full_kit: bool) {
    let mut m = Mesh::new(seed);
    let rev = op4_revokes_n4(&m);
    m.add_node(
        "n5",
        "op3",
        &["op1", "op2"],
        false,
        (T0 - DAY / 4, T0 + 300 * DAY),
        hlc(T0 - DAY / 4),
    );
    let mut kit5 = m.kit_for("n5", &["n1"]);
    kit5.revocations = if full_kit {
        let mut t = m.trust(&["n1", "n2", "n3", "n4"]);
        t.insert(rev.clone()).unwrap();
        t.revocation_set().objects
    } else {
        vec![rev.clone()]
    };
    let mut t5 = kit5.trust_set().unwrap();
    t5.insert(m.nodes["n5"].keys.clone()).unwrap();
    assert_eq!(t5.pending_len(), usize::from(!full_kit));
    let n5 = node_auth(&m, "n5", t5);
    let before = n5.trust().read().unwrap().len();

    let kit4 = m.kit_for("n4", &["n5"]);
    let mut t4 = kit4.trust_set().unwrap();
    for o in std::iter::once(&m.nodes["n5"].cert)
        .chain(&m.nodes["n5"].endorsements)
        .chain([&m.nodes["n5"].keys])
    {
        t4.insert(o.clone()).unwrap();
    }
    let n4 = node_auth(&m, "n4", t4);
    let (r, i) = connect(&n5, &n4, peer(&m, "n5")).await;
    assert!(
        matches!(r, Err(AuthError::Status(0x11))),
        "full kit {full_kit}: {r:?}"
    );
    assert!(i.is_err(), "the revoked node gets no AuthAccept");
    let t = n5.trust();
    let t = t.read().unwrap();
    assert_eq!(
        t.judge(T0, SYNCED).node(&m.nodes["n4"].key.kid()),
        NodeStatus::Revoked
    );
    if full_kit {
        assert_eq!(t.len(), before, "nothing stored from the revoked node");
    } else {
        // The waiting revocation is kept with the NodeCert that resolved it.
        assert!(t.contains(&rev.oid()));
        assert_eq!(t.pending_len(), 0);
    }
}

#[tokio::test]
async fn rogue_e_revoked_node_refused_by_a_node_whose_kit_resolves_its_revocation() {
    revoked_node_dials_a_newer_node(901, true).await;
}

#[tokio::test]
async fn rogue_e_revoked_node_refused_where_its_revocation_waits() {
    revoked_node_dials_a_newer_node(902, false).await;
}

/// §8.4 over mm-net's Transport: a joiner dials in mode 4, then in mode 1
/// to a peer that accepted it; a peer that lacks its NodeCert (restarted
/// with an older trust set) refuses mode 1 with 0x10, and [`dial`] retries
/// once in mode 4, which succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dialer_uses_mode_4_until_the_peer_holds_its_cert_and_retries_once() {
    use mm_admission::net::dial;
    use mm_net::LinkClass;
    use mm_net::session::{EndpointSettings, Transport};

    let m = Mesh::new(76);
    let bind = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let serve = |auth: Arc<AlliedAuthenticator>, n: usize| {
        let t =
            Arc::new(Transport::new(bind(), EndpointSettings::new(mm_net::ALPN), auth, 1).unwrap());
        let addr = t.local_addr().unwrap();
        let srv = t.clone();
        let task = tokio::spawn(async move {
            let mut out = Vec::new();
            for _ in 0..n {
                let inc = srv.incoming().await.unwrap();
                out.push(srv.admit(inc).await);
            }
            out
        });
        (t, addr, task)
    };
    let n2_id = peer(&m, "n2");

    // n4 joins with its kit.
    let kit = m.kit_for("n4", &["n2"]);
    let mut kt = kit.trust_set().unwrap();
    kt.insert(m.nodes["n4"].keys.clone()).unwrap();
    let n4 = Arc::new(node_auth(&m, "n4", kt));
    let n4_t = Transport::new(bind(), EndpointSettings::new(mm_net::ALPN), n4.clone(), 2).unwrap();
    assert_eq!(n4.mode_toward(&n2_id), Mode::Joining);

    // First n2: accepts n4 in mode 4, then again in mode 1.
    let n2a = Arc::new(node_auth_mode1(&m, "n2", m.genesis_trust()));
    let (_keep_a, addr_a, task_a) = serve(n2a.clone(), 2);
    let s1 = dial(&n4_t, &n4, addr_a, n2_id, LinkClass::Lan.settings())
        .await
        .expect("mode 4 admits the joiner");
    assert_eq!(
        n4.mode_toward(&n2_id),
        Mode::NodeToNode,
        "n2 holds n4's cert now"
    );
    let s2 = dial(&n4_t, &n4, addr_a, n2_id, LinkClass::Lan.settings())
        .await
        .expect("mode 1 admits it");
    let out = task_a.await.unwrap();
    assert!(out.iter().all(|r| r.is_ok()));
    drop((s1, s2));

    // n2 restarted from an older state, without n4's NodeCert: mode 1 is
    // refused with 0x10, and the dial retries once in mode 4.
    let n2b = Arc::new(node_auth_mode1(&m, "n2", m.genesis_trust()));
    let (_keep_b, addr_b, task_b) = serve(n2b.clone(), 2);
    let s3 = dial(&n4_t, &n4, addr_b, n2_id, LinkClass::Lan.settings())
        .await
        .expect("the retry in mode 4 admits it");
    let out = task_b.await.unwrap();
    assert!(out[0].is_err(), "mode 1 refused");
    assert!(out[1].is_ok(), "mode 4 accepted");
    assert_eq!(n4.mode_toward(&n2_id), Mode::NodeToNode);
    drop(s3);
}
