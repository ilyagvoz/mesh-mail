//! A simulated LAN segment for beacons (design §7.2, §19.1).
//!
//! In the harness every peer sits behind a relay, and the relay address a
//! node uses to reach a peer differs per viewer. A real beacon binds its
//! sender's address and port into its tag, so a sender here builds each
//! beacon for one receiver at a time: [`LanPort::broadcast`] calls the
//! sender's closure with the address the receiver will see it at (the
//! receiver's relay to the sender), and the receiver gets the datagram from
//! that address. Dialling the address it saw then crosses the simulated
//! link, as every other packet does.
//!
//! A beacon crosses the segment only while both ends are online and the link
//! between them is up.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use mm_testkit::{NodeCtx, Proto};
use tokio::sync::mpsc;

/// A datagram as received: who it appears to come from, and its bytes.
pub type LanFrame = (SocketAddr, Vec<u8>);

struct Member {
    ctx: NodeCtx,
    tx: mpsc::UnboundedSender<LanFrame>,
}

/// One broadcast domain.
pub struct LanSegment {
    name: String,
    members: Mutex<BTreeMap<String, Member>>,
}

impl fmt::Debug for LanSegment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanSegment")
            .field("name", &self.name)
            .field("members", &self.lock().keys().cloned().collect::<Vec<_>>())
            .finish()
    }
}

impl LanSegment {
    pub fn new(name: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            members: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The port through which node `member` uses this segment.
    pub fn port(self: &Arc<Self>, member: impl Into<String>) -> LanPort {
        LanPort {
            segment: self.clone(),
            member: member.into(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Member>> {
        self.members.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A node's attachment to a [`LanSegment`].
#[derive(Clone)]
pub struct LanPort {
    segment: Arc<LanSegment>,
    member: String,
}

impl fmt::Debug for LanPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LanPort")
            .field("segment", &self.segment.name)
            .field("member", &self.member)
            .finish()
    }
}

impl LanPort {
    pub fn member(&self) -> &str {
        &self.member
    }

    pub fn segment(&self) -> &str {
        &self.segment.name
    }

    /// Join the segment from a running node (again after each restart:
    /// frames queued for the previous run are dropped). Returns the receiver
    /// for datagrams others broadcast.
    pub fn attach(&self, ctx: &NodeCtx) -> LanRx {
        let (tx, rx) = mpsc::unbounded_channel();
        self.segment.lock().insert(
            self.member.clone(),
            Member {
                ctx: ctx.clone(),
                tx,
            },
        );
        LanRx { rx }
    }

    /// Send one datagram to every other attached member that can hear this
    /// one now. `build` gets the address that member will see the datagram
    /// come from, which is also where it reaches this node over UDP. Returns
    /// how many members it reached.
    pub fn broadcast(&self, build: impl Fn(SocketAddr) -> Vec<u8>) -> usize {
        let members = self.segment.lock();
        let Some(me) = members.get(&self.member) else {
            return 0;
        };
        let net = me.ctx.net();
        let mut reached = 0;
        for (name, member) in members.iter() {
            if *name == self.member || !net.is_up(&self.member, name) {
                continue;
            }
            // The receiver's way back to us: its relay to this node.
            let Some(seen_as) = member.ctx.peer(&self.member, Proto::Udp) else {
                continue;
            };
            if member.tx.send((seen_as, build(seen_as))).is_ok() {
                reached += 1;
            }
        }
        reached
    }
}

/// Datagrams arriving from the segment.
#[derive(Debug)]
pub struct LanRx {
    rx: mpsc::UnboundedReceiver<LanFrame>,
}

impl LanRx {
    /// The next datagram, or `None` once this attachment was replaced.
    pub async fn recv(&mut self) -> Option<LanFrame> {
        self.rx.recv().await
    }

    /// A datagram if one is waiting.
    pub fn try_recv(&mut self) -> Option<LanFrame> {
        self.rx.try_recv().ok()
    }
}

/// A [`LanPort`] as discovery's [`mm_discovery::Lan`]: what a node
/// beacons goes to every member that hears it, and what they beacon comes
/// back from the address this node sees them at.
pub struct PortLan {
    port: LanPort,
    rx: tokio::sync::Mutex<LanRx>,
}

impl fmt::Debug for PortLan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortLan").field("port", &self.port).finish()
    }
}

impl PortLan {
    /// Attaches `port` for the node running in `ctx`.
    pub fn attach(port: LanPort, ctx: &NodeCtx) -> Arc<Self> {
        let rx = port.attach(ctx);
        Arc::new(Self {
            port,
            rx: tokio::sync::Mutex::new(rx),
        })
    }
}

impl mm_discovery::Lan for PortLan {
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize {
        self.port.broadcast(build)
    }

    fn recv(&self) -> mm_discovery::lan::BoxFuture<'_, Option<LanFrame>> {
        Box::pin(async move { self.rx.lock().await.recv().await })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mm_testkit::{Mesh, Seed};

    use super::*;

    #[tokio::test]
    async fn beacons_carry_the_relay_address_each_receiver_sees() {
        let mesh = Mesh::builder().seed(Seed(5)).build();
        let lan = LanSegment::new("lan1");
        let a = mesh.add_external("a").unwrap();
        let b = mesh.add_external("b").unwrap();
        let c = mesh.add_external("c").unwrap();
        // Peers have relays to "a" once it listens.
        let _sock = a.bind_udp().unwrap();
        b.wait_peer("a", Proto::Udp, Duration::from_secs(5))
            .await
            .unwrap();
        let pa = lan.port("a");
        let _ra = pa.attach(&a);
        let mut rb = lan.port("b").attach(&b);
        let mut rc = lan.port("c").attach(&c);

        assert_eq!(pa.broadcast(|seen| seen.port().to_be_bytes().to_vec()), 2);
        let (from_b, bytes_b) = rb.try_recv().unwrap();
        let (from_c, bytes_c) = rc.try_recv().unwrap();
        assert_eq!(Some(from_b), b.peer("a", Proto::Udp));
        assert_eq!(Some(from_c), c.peer("a", Proto::Udp));
        assert_ne!(from_b, from_c, "each viewer has its own relay");
        assert_eq!(bytes_b, from_b.port().to_be_bytes());
        assert_eq!(bytes_c, from_c.port().to_be_bytes());

        // Offline members neither hear nor are heard.
        mesh.set_offline("c", true);
        assert_eq!(pa.broadcast(|_| vec![1]), 1);
        assert_eq!(rb.try_recv().map(|f| f.1), Some(vec![1]));
        assert!(rc.try_recv().is_none());
        mesh.set_offline("a", true);
        assert_eq!(pa.broadcast(|_| vec![2]), 0);
        mesh.set_offline("a", false);
        mesh.set_offline("c", false);

        // A cut link stops beacons; a sender not listening reaches nobody.
        mesh.net().cut("a", "b");
        assert_eq!(pa.broadcast(|_| vec![3]), 1);
        assert_eq!(rc.try_recv().map(|f| f.1), Some(vec![3]));
        assert!(rb.try_recv().is_none());
        assert_eq!(lan.port("b").broadcast(|_| vec![4]), 0);
    }

    #[tokio::test]
    async fn reattaching_replaces_the_receiver() {
        let mesh = Mesh::builder().seed(Seed(6)).build();
        let lan = LanSegment::new("lan1");
        let a = mesh.add_external("a").unwrap();
        let b = mesh.add_external("b").unwrap();
        let _sock = a.bind_udp().unwrap();
        b.wait_peer("a", Proto::Udp, Duration::from_secs(5))
            .await
            .unwrap();
        let pa = lan.port("a");
        let _ra = pa.attach(&a);
        let mut old = lan.port("b").attach(&b);
        let mut new = lan.port("b").attach(&b);
        assert_eq!(pa.broadcast(|_| vec![9]), 1);
        assert!(old.recv().await.is_none());
        assert_eq!(new.try_recv().map(|f| f.1), Some(vec![9]));
    }
}
