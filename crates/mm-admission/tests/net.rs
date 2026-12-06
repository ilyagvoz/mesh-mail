//! [`AlliedAuthenticator`] as mm-net's `Authenticator`, over real QUIC
//! connections built with mm-net's own TLS setup: allied nodes and the
//! joiner are admitted; a rogue is refused before the responder writes a
//! byte; a revoked node gets its status code.

mod common;

use std::sync::{Arc, RwLock};

use common::{Mesh, SYNCED, T0, hlc};
use mm_admission::auth::Creds;
use mm_admission::mint;
use mm_admission::net::{AlliedAuthenticator, Clock};
use mm_admission::object::{Revocation, revoke};
use mm_admission::rng::SeededRng;
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::trust::TrustSet;
use mm_net::auth::{AuthError, Authenticated, Authenticator};
use mm_net::{PeerId, tls};

fn at_t0() -> Clock {
    Arc::new(|| (T0, SYNCED))
}

fn node_auth(m: &Mesh, name: &str, creds: Creds, trust: TrustSet) -> AlliedAuthenticator {
    let n = &m.nodes[name];
    AlliedAuthenticator::new(
        SigningKey::from_seed(&n.key.to_seed()),
        vec![n.hs.clone()],
        creds,
        Arc::new(RwLock::new(trust)),
        at_t0(),
    )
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
        let r = server.respond(&conn).await;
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
    let n1 = node_auth(
        &m,
        "n1",
        Creds::Cert(m.nodes["n1"].cert.oid()),
        m.genesis_trust(),
    );
    let n2 = node_auth(
        &m,
        "n2",
        Creds::Cert(m.nodes["n2"].cert.oid()),
        m.genesis_trust(),
    );
    assert_eq!(n1.local_id(), peer(&m, "n1"));
    let (r, i) = connect(&n2, &n1, peer(&m, "n2")).await;
    assert_eq!(r.unwrap().peer, peer(&m, "n1"));
    assert_eq!(i.unwrap().peer, peer(&m, "n2"));
}

#[tokio::test]
async fn the_joiner_is_admitted_and_its_certificate_stored() {
    let m = Mesh::new(71);
    let kit = m.kit_for("n4", &["n2"]);
    let mut kit_trust = kit.trust_set().unwrap();
    kit_trust.insert(m.nodes["n4"].keys.clone()).unwrap();
    let n4 = node_auth(&m, "n4", Creds::Bundle(kit.bundle()), kit_trust);
    let n2 = node_auth(
        &m,
        "n2",
        Creds::Cert(m.nodes["n2"].cert.oid()),
        m.genesis_trust(),
    );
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
    let n2 = node_auth(
        &m,
        "n2",
        Creds::Cert(m.nodes["n2"].cert.oid()),
        m.genesis_trust(),
    );
    // The joiner's bundle, stolen by a node with its own key.
    let kit = m.kit_for("n4", &["n2"]);
    let mut rng = SeededRng::new(720);
    let rogue = AlliedAuthenticator::new(
        SigningKey::generate(&mut rng),
        vec![m.nodes["n4"].hs.clone()],
        Creds::Bundle(kit.bundle()),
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
    let n2 = node_auth(&m, "n2", Creds::Cert(m.nodes["n2"].cert.oid()), t2);
    let n3a = node_auth(
        &m,
        "n3",
        Creds::Cert(m.nodes["n3"].cert.oid()),
        m.genesis_trust(),
    );
    let (r, i) = connect(&n2, &n3a, peer(&m, "n2")).await;
    assert!(matches!(r, Err(AuthError::Status(0x11))), "{r:?}");
    assert!(i.is_err());
}

#[tokio::test]
async fn dialling_a_node_that_is_not_allied_sends_nothing() {
    let m = Mesh::new(74);
    let n1 = node_auth(
        &m,
        "n1",
        Creds::Cert(m.nodes["n1"].cert.oid()),
        m.genesis_trust(),
    );
    let n2 = node_auth(
        &m,
        "n2",
        Creds::Cert(m.nodes["n2"].cert.oid()),
        m.genesis_trust(),
    );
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
    let server = transport(
        node_auth(&m, "n2", Creds::Cert(m.nodes["n2"].cert.oid()), t2),
        1,
    );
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
    let n1 = transport(
        node_auth(
            &m,
            "n1",
            Creds::Cert(m.nodes["n1"].cert.oid()),
            m.genesis_trust(),
        ),
        2,
    );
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
            Creds::Bundle(kit.bundle()),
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
    let n3a = transport(
        node_auth(
            &m,
            "n3",
            Creds::Cert(m.nodes["n3"].cert.oid()),
            m.genesis_trust(),
        ),
        4,
    );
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
