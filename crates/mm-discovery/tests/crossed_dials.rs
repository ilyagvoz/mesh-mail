//! Two nodes that dial each other at once finish two handshakes, one each
//! way, and each brings a session up. The peer builds a Hello for each,
//! and the two can differ: its discovery key may change between them. The
//! Hello the authenticator keeps per peer is whichever handshake finished
//! last, perhaps the one whose session is then dropped. Discovery decides
//! at session-up whether to hand its key on from the epoch the peer's
//! Hello stated, so it must read that session's own Hello.
//!
//! The crossed sessions here come up through mm-net's `Transport` with the
//! real authenticator; the node's tie-break between them is not run, as
//! each session that comes up must be decided on its own Hello either way.

use crate::common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::Net;
use mm_admission::NodeId;
use mm_admission::cbor::Value;
use mm_admission::net::{AlliedAuthenticator, session_hello, system_clock};
use mm_admission::sig::Signer;
use mm_discovery::lan::BoxFuture;
use mm_discovery::{Dialer, Discovery, DiscoveryConfig, NodeHook, wire};
use mm_net::session::{EndpointSettings, Transport};
use mm_net::{LinkClass, PeerId, Session};
use mm_node::{SessionHook, Spawner};
use mm_testkit::LinkProfile;

/// A dialer that dials nothing.
struct NoDialer;

impl Dialer for NoDialer {
    fn dial(&self, _: NodeId, _: &str, _: SocketAddr) {}

    fn probe(&self, _: NodeId, _: &str, _: SocketAddr) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn connected(&self) -> Vec<NodeId> {
        Vec::new()
    }
}

fn transport(auth: Arc<AlliedAuthenticator>, seed: u64) -> Arc<Transport> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Arc::new(Transport::new(socket, EndpointSettings::new(mm_net::ALPN), auth, seed).unwrap())
}

async fn admit_one(t: Arc<Transport>) -> Session {
    let incoming = t.incoming().await.expect("an incoming connection");
    t.admit(incoming).await.expect("an allied initiator")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_crossed_session_comes_up_on_its_own_handshakes_hello() {
    let net = Net::new(91, LinkProfile::perfect());
    let (boot1, boot2) = (net.boot("N1"), net.boot("N2"));
    let key = boot1.kit.disc_key.clone().expect("N1's kit key");
    let a1 = Arc::new(AlliedAuthenticator::from_bootstrap(&boot1, system_clock()).unwrap());
    let a2 = Arc::new(AlliedAuthenticator::from_bootstrap(&boot2, system_clock()).unwrap());
    let (n1, n2) = (
        PeerId(boot1.identity().kid().0),
        PeerId(boot2.identity().kid().0),
    );

    // N2's Hellos, in the order it builds them: the first states an epoch
    // above N1's (N1 hands it nothing), the second none (N1 hands it its
    // key). Which handshake gets which is the race's to decide.
    let above = key.epoch + 1;
    let built = Arc::new(AtomicU64::new(0));
    {
        let built = built.clone();
        a2.set_hello(Arc::new(move || {
            match built.fetch_add(1, Ordering::SeqCst) {
                0 => Value::map([wire::hello_entry(above)]),
                _ => Value::Map(Vec::new()),
            }
        }));
    }

    // Both dial at once, and both admit.
    let (t1, t2) = (transport(a1.clone(), 1), transport(a2.clone(), 2));
    let (addr1, addr2) = (t1.local_addr().unwrap(), t2.local_addr().unwrap());
    let (out1, in1, out2, in2) = tokio::join!(
        t1.dial(addr2, n2, LinkClass::Lan.settings()),
        admit_one(t1.clone()),
        t2.dial(addr1, n1, LinkClass::Lan.settings()),
        admit_one(t2.clone()),
    );
    let (out1, out2) = (out1.expect("N1 dials N2"), out2.expect("N2 dials N1"));
    assert_eq!(built.load(Ordering::SeqCst), 2, "one Hello per handshake");
    assert_eq!((out1.peer(), in1.peer()), (n2, n2));
    assert_eq!((out2.peer(), in2.peer()), (n1, n1));

    // Each of N1's two sessions with N2 carries the Hello of its own
    // handshake: one states the epoch, the other none.
    let stated: Vec<Option<u64>> = [&out1, &in1]
        .iter()
        .map(|s| session_hello(s).as_ref().and_then(wire::hello_epoch))
        .collect();
    let mut sorted = stated.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [None, Some(u64::from(above))], "{stated:?}");

    // Session up on each, with a discovery of its own on N1's key: the
    // key goes to N2 on the session whose Hello stated no epoch, and on
    // that one alone. The Hello kept per peer is one of the two, so a
    // hook that read it would decide both sessions alike.
    let mut sent = Vec::new();
    for s in [&out1, &in1] {
        let disc = Discovery::new(
            DiscoveryConfig::new(boot1.identity().kid()),
            Some(key.clone()),
            a1.trust(),
            system_clock(),
        );
        let spawn: Spawner = Arc::new(|_| {});
        disc.start(Arc::new(NoDialer), None, None, spawn);
        NodeHook::new(disc.clone()).session_up(s);
        sent.push(disc.stats().keys_sent);
    }
    let expected: Vec<u64> = stated.iter().map(|e| u64::from(e.is_none())).collect();
    assert_eq!(
        sent, expected,
        "keys sent on the outbound and the inbound session; their Hellos stated {stated:?}"
    );
    assert_eq!(sent.iter().sum::<u64>(), 1, "one of two sessions hands on");

    for s in [out1, in1, out2, in2] {
        s.close(0, b"");
    }
}
