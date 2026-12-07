//! A node without the mesh's trust is refused before it learns anything:
//! the generic refusal (close 0x10, empty reason), no application data,
//! and nothing stored.

mod common;

use common::*;
use mm_net::cbor::Value;
use mm_net::rpc::{Request, close, op};
use mm_net::{Authenticator, SharedSecretTrust, frame, tls};
use mm_node::NodeParams;
use mm_testkit::{LinkProfile, Proto};
use quinn::{ConnectionError, VarInt};

async fn rogue_connect(addr: std::net::SocketAddr) -> quinn::Connection {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(
        tls::client_crypto(mm_net::ALPN).unwrap(),
    ));
    endpoint
        .connect(addr, tls::SERVER_NAME)
        .unwrap()
        .await
        .unwrap()
}

fn assert_generic_refusal(conn: &quinn::Connection) {
    match conn.close_reason() {
        Some(ConnectionError::ApplicationClosed(c)) => {
            assert_eq!(c.error_code, VarInt::from_u32(close::REFUSED));
            assert!(c.reason.is_empty(), "the refusal says nothing");
        }
        other => panic!("expected the generic refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rogue_node_is_refused_and_learns_nothing() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(21, LinkProfile::satellite());
    m.add_node("s1", NodeParams::for_tests(), &[]);
    let s1 = m.wait_started("s1").await;
    let rogue = m.mesh.add_external("rogue").unwrap();
    let addr = rogue.wait_peer("s1", Proto::Udp, secs(10)).await.unwrap();

    // (a) The wrong secret, claiming to be a node of the mesh.
    let conn = rogue_connect(addr).await;
    let impostor = SharedSecretTrust::new(id("s2"), MESH_ID, [0x13; 32]);
    let result = impostor.initiate(&conn, id("s1")).await;
    assert!(result.is_err(), "authentication must fail");
    let _ = conn.closed().await;
    assert_generic_refusal(&conn);
    assert!(
        conn.accept_bi().await.is_err(),
        "the node opened no stream to the rogue"
    );

    // (b) No authentication at all: straight to an Offer.
    let conn = rogue_connect(addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let offer = Request::new(op::OFFER, Value::map([(0, Value::Array(vec![]))]));
    frame::write(&mut send, &offer.to_value()).await.unwrap();
    let _ = send.finish();
    let got = frame::read(&mut recv, 1 << 16).await;
    assert!(
        !matches!(got, Ok(Some(_))),
        "no response to a request before authentication: {got:?}"
    );
    let _ = conn.closed().await;
    assert_generic_refusal(&conn);

    // (c) The right secret but the wrong mesh: the TLS exporter binding
    // differs, so the proof fails too.
    let conn = rogue_connect(addr).await;
    let other_mesh = SharedSecretTrust::new(id("s2"), [0x99; 32], SECRET);
    assert!(other_mesh.initiate(&conn, id("s1")).await.is_err());
    let _ = conn.closed().await;
    assert_generic_refusal(&conn);

    m.wait(secs(10), "s1 to count the refusals", || {
        s1.stats().is_ok_and(|s| s.auth_refusals >= 3)
    })
    .await;
    let stats = s1.stats().unwrap();
    assert_eq!(stats.sessions_opened, 0, "{stats:?}");
    assert_eq!(stats.items_received, 0);
    assert_eq!(s1.queue_size().unwrap(), (0, 0), "nothing stored");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_sharing_the_trust_connect_both_ways() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(22, LinkProfile::satellite());
    m.add_node("s1", NodeParams::for_tests(), &[]);
    m.add_node("s2", NodeParams::for_tests(), &[]);
    m.wait_connected("s1", "s2", secs(30)).await;
    m.wait_connected("s2", "s1", secs(30)).await;
    // Both sides dial at start; exactly one session survives the
    // simultaneous dial, on both sides.
    tokio::time::sleep(secs(3)).await;
    let a = m.node("s1").stats().unwrap();
    let b = m.node("s2").stats().unwrap();
    assert!(a.sessions_opened >= 1 && b.sessions_opened >= 1);
    assert_eq!(m.node("s1").connected().unwrap(), vec![id("s2")]);
    assert_eq!(m.node("s2").connected().unwrap(), vec![id("s1")]);
}

/// A dial on a flapping link gives up attempts it no longer needs, closing
/// them with 0x18 (duplicate session) before authenticating. The node
/// does not count those as refusals: an honest neighbour would otherwise
/// soon pass the limit of five a minute and be shut out for ten minutes.
/// A connection closed any other way before authenticating still counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_given_up_with_0x18_is_no_refusal() {
    let _t = TIMING.lock().await;
    let m = TestMesh::new(23, LinkProfile::perfect().with_latency(ms(50)));
    m.add_node("s1", NodeParams::for_tests(), &[]);
    let s1 = m.wait_started("s1").await;
    let peer = m.mesh.add_external("peer").unwrap();
    let addr = peer.wait_peer("s1", Proto::Udp, secs(10)).await.unwrap();
    for _ in 0..6 {
        let conn = rogue_connect(addr).await;
        // Let the node finish its side of the handshake first.
        tokio::time::sleep(ms(500)).await;
        conn.close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
    }
    tokio::time::sleep(secs(2)).await;
    assert_eq!(s1.stats().unwrap().auth_refusals, 0, "given-up attempts");
    let conn = rogue_connect(addr).await;
    tokio::time::sleep(ms(500)).await;
    conn.close(VarInt::from_u32(close::NORMAL), b"");
    m.wait(secs(10), "s1 to count the plain close", || {
        s1.stats().is_ok_and(|s| s.auth_refusals == 1)
    })
    .await;
}
