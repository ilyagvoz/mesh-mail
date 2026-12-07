//! Sessions that wait on a decision (design §7.4): between two sessions
//! dialled by one node the newer wins, also while they wait. Over
//! loopback, so fast.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mm_net::rpc::close;
use mm_net::{EndpointSettings, LinkClass, PeerId, SharedSecretTrust, Transport};
use mm_node::{Node, NodeConfig, NodeParams, PeerAddr, SystemClock, TestCodec, tokio_spawner};
use quinn::{ConnectionError, VarInt};

const MESH_ID: [u8; 32] = [0x01; 32];
const SECRET: [u8; 32] = [0x42; 32];

fn id(name: &str) -> PeerId {
    PeerId::for_test_name(name)
}

/// The higher-id node dials twice while the lower-id node holds the
/// session it dialled itself. The lower end probes its held session for
/// each new one; the held session's far end never answers, so each probe
/// would wait out its timeout. The second dial means the dialler gave the
/// first up (a redial on a flapping link does that): the first must close
/// at once, not wait for its probe and then be registered after the
/// second, which would leave this end holding the session the dialler
/// gave up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_dial_supersedes_one_still_waiting_on_a_probe() {
    let (lo, hi) = if id("a") < id("b") {
        ("a", "b")
    } else {
        ("b", "a")
    };
    let dir = tempfile::tempdir().unwrap();
    let node_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let node_addr = node_socket.local_addr().unwrap();
    let mut config = NodeConfig::new(lo, id(lo), dir.path());
    config.mesh_id = MESH_ID;
    config.params = NodeParams {
        probe_timeout: Some(Duration::from_secs(30)),
        ..NodeParams::for_tests()
    };
    let node = Node::start(
        config,
        node_socket,
        Arc::new(SharedSecretTrust::new(id(lo), MESH_ID, SECRET)),
        Arc::new(TestCodec),
        Arc::new(SystemClock),
        tokio_spawner(),
    )
    .unwrap();

    // The higher-id peer, as a bare transport that serves nothing.
    let peer_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer_addr = peer_socket.local_addr().unwrap();
    let peer = Arc::new(
        Transport::new(
            peer_socket,
            EndpointSettings::new(mm_net::ALPN),
            Arc::new(SharedSecretTrust::new(id(hi), MESH_ID, SECRET)),
            7,
        )
        .unwrap(),
    );
    node.add_peer(PeerAddr {
        id: id(hi),
        name: hi.into(),
        addr: peer_addr,
        link_rate_kbps: None,
    })
    .unwrap();
    let held = peer.admit(peer.incoming().await.unwrap()).await.unwrap();
    let start = Instant::now();
    while !node.connected().unwrap().contains(&id(hi)) {
        assert!(start.elapsed() < Duration::from_secs(10), "no session");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let link = LinkClass::Lan.settings();
    let first = peer.dial(node_addr, id(lo), link).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!first.is_closed(), "waits on the probe of the held session");
    let second = peer.dial(node_addr, id(lo), link).await.unwrap();
    let start = Instant::now();
    while !first.is_closed() {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "the superseded session still waits"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    match first.closed().await {
        ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code, VarInt::from_u32(close::DUPLICATE_SESSION));
        }
        other => panic!("closed by {other:?}"),
    }
    assert!(
        !second.is_closed(),
        "the newer one still waits on its probe"
    );
    assert!(!held.is_closed());
}
