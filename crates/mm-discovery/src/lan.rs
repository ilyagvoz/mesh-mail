//! Where beacons travel: a [`Lan`] is one node's attachment to its local
//! networks (design §7.2). [`UdpLan`] is the real one, over UDP multicast;
//! the acceptance run's simulated segment is another.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// IPv4 beacon group (§7.2): administratively scoped (RFC 2365).
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 1);
/// IPv6 beacon group (§7.2): link-local.
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x4d4d, 1);

/// One node's attachment to its local networks.
pub trait Lan: Send + Sync + 'static {
    /// Sends one beacon on every interface. `build` gets the address
    /// receivers will dial, which the beacon's tag binds: the interface
    /// address with the node's QUIC port. Returns how many datagrams went
    /// out.
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize;

    /// The next datagram heard, with its source address; `None` once the
    /// attachment is gone.
    fn recv(&self) -> BoxFuture<'_, Option<(SocketAddr, Vec<u8>)>>;
}

impl<T: Lan + ?Sized> Lan for Arc<T> {
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize {
        (**self).broadcast(build)
    }

    fn recv(&self) -> BoxFuture<'_, Option<(SocketAddr, Vec<u8>)>> {
        (**self).recv()
    }
}

/// The interfaces a [`UdpLan`] beacons on. Interfaces an operator set as
/// private-off are simply not listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdpLanConfig {
    /// IPv4 interface addresses.
    pub v4: Vec<Ipv4Addr>,
    /// IPv6 link-local addresses with their interface index (scope id).
    pub v6: Vec<(Ipv6Addr, u32)>,
    /// The node's QUIC port, stated in every beacon.
    pub quic_port: u16,
    /// Where beacons go (`beacon_port`, 47701).
    pub beacon_port: u16,
}

/// Beacons over UDP multicast: 239.255.77.1 and ff02::4d4d:1, port 47701.
#[derive(Debug)]
pub struct UdpLan {
    config: UdpLanConfig,
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
}

fn reusable(domain: Domain) -> io::Result<Socket> {
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

impl UdpLan {
    /// Binds the beacon port and joins the groups on every listed
    /// interface. Needs a Tokio runtime.
    pub fn bind(config: UdpLanConfig) -> io::Result<Self> {
        let v4 = if config.v4.is_empty() {
            None
        } else {
            let s = reusable(Domain::IPV4)?;
            s.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.beacon_port).into())?;
            for ip in &config.v4 {
                s.join_multicast_v4(&GROUP_V4, ip)?;
            }
            s.set_multicast_loop_v4(true)?;
            s.set_multicast_ttl_v4(1)?;
            Some(UdpSocket::from_std(s.into())?)
        };
        let v6 = if config.v6.is_empty() {
            None
        } else {
            let s = reusable(Domain::IPV6)?;
            s.set_only_v6(true)?;
            s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, config.beacon_port, 0, 0).into())?;
            for (_, scope) in &config.v6 {
                s.join_multicast_v6(&GROUP_V6, *scope)?;
            }
            s.set_multicast_loop_v6(true)?;
            s.set_multicast_hops_v6(1)?;
            Some(UdpSocket::from_std(s.into())?)
        };
        Ok(Self { config, v4, v6 })
    }

    pub fn config(&self) -> &UdpLanConfig {
        &self.config
    }
}

impl Lan for UdpLan {
    fn broadcast(&self, build: &dyn Fn(SocketAddr) -> Vec<u8>) -> usize {
        let mut sent = 0;
        let port = self.config.quic_port;
        if let Some(s) = &self.v4 {
            for ip in &self.config.v4 {
                if SockRef::from(s).set_multicast_if_v4(ip).is_err() {
                    continue;
                }
                let datagram = build(SocketAddr::new(IpAddr::V4(*ip), port));
                let to = SocketAddr::from(SocketAddrV4::new(GROUP_V4, self.config.beacon_port));
                // A direct send: Tokio's try_send_to waits for readiness
                // it has not polled yet, and a datagram socket is nearly
                // always writable.
                if SockRef::from(s).send_to(&datagram, &to.into()).is_ok() {
                    sent += 1;
                }
            }
        }
        if let Some(s) = &self.v6 {
            for (ip, scope) in &self.config.v6 {
                // The scope id in the destination picks the interface on
                // Linux; setting it on the socket too makes that explicit
                // on every system.
                if SockRef::from(s).set_multicast_if_v6(*scope).is_err() {
                    continue;
                }
                let datagram = build(SocketAddr::new(IpAddr::V6(*ip), port));
                let to = SocketAddr::from(SocketAddrV6::new(
                    GROUP_V6,
                    self.config.beacon_port,
                    0,
                    *scope,
                ));
                if SockRef::from(s).send_to(&datagram, &to.into()).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    fn recv(&self) -> BoxFuture<'_, Option<(SocketAddr, Vec<u8>)>> {
        Box::pin(async move {
            // A beacon is 48 bytes; anything longer is not one, and is cut
            // here and dropped by the reader.
            let mut a = [0u8; 64];
            let mut b = [0u8; 64];
            loop {
                let r = match (&self.v4, &self.v6) {
                    (Some(v4), Some(v6)) => tokio::select! {
                        r = v4.recv_from(&mut a) => r.map(|(n, f)| (f, a[..n].to_vec())),
                        r = v6.recv_from(&mut b) => r.map(|(n, f)| (f, b[..n].to_vec())),
                    },
                    (Some(s), None) | (None, Some(s)) => {
                        s.recv_from(&mut a).await.map(|(n, f)| (f, a[..n].to_vec()))
                    }
                    (None, None) => return std::future::pending().await,
                };
                match r {
                    Ok(f) => return Some(f),
                    // A datagram socket's errors (an ICMP report, say) are
                    // about one packet: keep listening.
                    Err(e) => {
                        tracing::debug!("beacon socket: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two attachments on one host hear each other's beacons over the
    /// loopback interface, with the interface address and QUIC port given
    /// to the builder.
    #[tokio::test]
    async fn udp_multicast_on_loopback() {
        let port = 40_000 + (std::process::id() % 20_000) as u16;
        let cfg = |quic| UdpLanConfig {
            v4: vec![Ipv4Addr::LOCALHOST],
            v6: Vec::new(),
            quic_port: quic,
            beacon_port: port,
        };
        let (a, b) = match (UdpLan::bind(cfg(47700)), UdpLan::bind(cfg(47800))) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                // Some sandboxes have no multicast on loopback at all.
                eprintln!("skipped: no loopback multicast here: {e}");
                return;
            }
        };
        let sent = a.broadcast(&|at| {
            let mut v = vec![0u8; 48];
            v[..2].copy_from_slice(&at.port().to_be_bytes());
            v[2..6].copy_from_slice(&match at.ip() {
                IpAddr::V4(ip) => ip.octets(),
                IpAddr::V6(_) => [0; 4],
            });
            v
        });
        assert_eq!(sent, 1);
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), b.recv()).await;
        let (from, bytes) = got.expect("delivered").expect("open");
        assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(&bytes[..2], &47700u16.to_be_bytes());
        assert_eq!(&bytes[2..6], &[127, 0, 0, 1]);
    }
}
