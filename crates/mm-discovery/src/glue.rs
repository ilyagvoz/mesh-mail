//! Discovery in a running `mm-node` node with `mm-admission`'s
//! authenticator: [`NodeHandle`] as the [`Dialer`], [`NodeHook`] as the
//! node's [`SessionHook`] for op 13 and new sessions, and the Hello entry
//! the authenticator sends.
//!
//! Wiring, in order:
//! 1. make the [`Discovery`], with the authenticator's trust set;
//! 2. `auth.set_hello(hello_source(&disc))`;
//! 3. put `NodeHook::new(disc.clone())` in the node config's `hooks`,
//!    and start the node;
//! 4. `disc.start(Arc::new(handle), lan, resolver, spawner)`.

use std::net::SocketAddr;
use std::sync::Arc;

use mm_admission::NodeId;
use mm_admission::ids::Kid;
use mm_admission::net::{HelloSource, session_hello};
use mm_net::rpc::op;
use mm_net::{PeerId, Request, Response, Session};
use mm_node::{NodeHandle, PeerAddr, SessionHook};

use crate::agent::{Dialer, Discovery};
use crate::lan::BoxFuture;
use crate::wire;

fn peer_addr(node: NodeId, name: &str, addr: SocketAddr) -> PeerAddr {
    PeerAddr {
        id: PeerId(node.0),
        name: name.to_owned(),
        addr,
        link_rate_kbps: None,
    }
}

impl Dialer for NodeHandle {
    fn dial(&self, node: NodeId, name: &str, addr: SocketAddr) {
        let _ = self.add_peer(peer_addr(node, name, addr));
    }

    fn probe(&self, node: NodeId, name: &str, addr: SocketAddr) -> BoxFuture<'_, bool> {
        let peer = peer_addr(node, name, addr);
        Box::pin(async move { self.dial_once(peer).await.unwrap_or(false) })
    }

    fn connected(&self) -> Vec<NodeId> {
        self.connected()
            .unwrap_or_default()
            .into_iter()
            .map(|p| Kid(p.0))
            .collect()
    }
}

/// The node's hook: serves op 13 and tells discovery of each session,
/// with the epoch the peer stated in that session's own Hello. A node with a trust store does
/// both only once the session's trust sync is done (Ready, §8.6, §9.4), so
/// a key goes to, or is taken from, no peer before it.
#[derive(Debug)]
pub struct NodeHook {
    disc: Arc<Discovery>,
}

impl NodeHook {
    pub fn new(disc: Arc<Discovery>) -> Arc<Self> {
        Arc::new(Self { disc })
    }
}

const OPS: [u64; 1] = [op::DISCOVERY_KEY];

impl SessionHook for NodeHook {
    fn ops(&self) -> &[u64] {
        &OPS
    }

    fn serve(&self, peer: PeerId, request: &Request) -> Response {
        self.disc.serve(peer, request)
    }

    /// The epoch comes from the Hello of this session's own handshake,
    /// not the one kept for the peer: when two nodes dial each other at
    /// once, the other handshake (perhaps the one whose session is
    /// dropped) may finish last.
    fn session_up(&self, session: &Session) {
        let epoch = session_hello(session).as_ref().and_then(wire::hello_epoch);
        self.disc.on_session(session, epoch);
    }
}

/// The Hello the authenticator sends: key 7, the newest epoch (§8.4).
pub fn hello_source(disc: &Arc<Discovery>) -> HelloSource {
    let weak = Arc::downgrade(disc);
    Arc::new(move || match weak.upgrade() {
        Some(d) => d.hello(),
        None => mm_admission::cbor::Value::Map(Vec::new()),
    })
}
