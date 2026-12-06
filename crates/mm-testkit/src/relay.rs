//! Userspace relays that carry real UDP and TCP traffic between two named
//! endpoints through a [`FaultNet`] link.
//!
//! A relay for `from -> to` listens on a loopback port of its own. `from`
//! sends to that port instead of to `to`'s real address; the relay forwards
//! each packet (or stream chunk) to `to` after the `from -> to` link has had
//! its way with it, and carries replies back through the `to -> from` link.
//! No root, no `tc`/`netem`, no kernel modules: it runs the same on Linux,
//! macOS and Windows.
//!
//! The relay's address stays the same while the far end restarts on another
//! port ([`UdpRelay::set_target`]), so peers keep dialling one address, as
//! they would a real host.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::log::LinkId;
use crate::net::FaultNet;

const MAX_DATAGRAM: usize = 65_536;

/// A UDP flow with no traffic either way for this long is forgotten, and
/// its upstream socket closed, so relays don't pile up sockets and tasks for
/// sources that went away. A flow that speaks again gets a new upstream
/// port, as after a NAT rebinding. Well above QUIC's default idle timeout.
pub const UDP_FLOW_IDLE: Duration = Duration::from_secs(120);

/// Bind a loopback UDP socket without awaiting, so callers can stay sync.
pub(crate) fn bind_udp_std() -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

pub(crate) fn bind_tcp_std() -> io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Errors a UDP socket reports for the *previous* send, like Windows'
/// WSAECONNRESET after an ICMP port-unreachable. The socket stays usable.
fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

/// A datagram waiting for its delivery time.
struct Scheduled {
    at: Instant,
    seq: u64,
    ordinal: u64,
    data: Arc<[u8]>,
    socket: Arc<UdpSocket>,
    /// `None`: the relay's current target, read at delivery time.
    dest: Option<SocketAddr>,
}

impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        (self.at, self.seq) == (other.at, other.seq)
    }
}
impl Eq for Scheduled {}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Scheduled {
    /// Reversed, so the max-heap pops the earliest first.
    fn cmp(&self, other: &Self) -> Ordering {
        (other.at, other.seq).cmp(&(self.at, self.seq))
    }
}

/// Hands datagrams of one link direction on at their delivery times.
async fn deliver_datagrams(
    net: FaultNet,
    link: LinkId,
    target: watch::Receiver<Option<SocketAddr>>,
    mut rx: mpsc::UnboundedReceiver<Scheduled>,
) {
    let mut heap = BinaryHeap::new();
    let mut open = true;
    loop {
        let next = heap.peek().map(|s: &Scheduled| s.at);
        tokio::select! {
            msg = rx.recv(), if open => match msg {
                Some(s) => heap.push(s),
                None => open = false,
            },
            () = sleep_until_opt(next) => {
                let now = Instant::now();
                while heap.peek().is_some_and(|s| s.at <= now) {
                    let s = heap.pop().expect("peeked");
                    let dest = s.dest.or(*target.borrow());
                    let Some(dest) = dest else { continue };
                    if net.release(&link, s.ordinal, s.data.len(), false) {
                        // A failed send is a lost packet, as on a real wire.
                        let _ = s.socket.send_to(&s.data, dest).await;
                    }
                }
            }
        }
        if !open && heap.is_empty() {
            return;
        }
    }
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Pass one received datagram through `link` and queue its deliveries.
#[allow(clippy::too_many_arguments)]
fn shape_datagram(
    net: &FaultNet,
    link: &LinkId,
    data: &[u8],
    listener: bool,
    socket: &Arc<UdpSocket>,
    dest: Option<SocketAddr>,
    seq: &mut u64,
    tx: &mpsc::UnboundedSender<Scheduled>,
) {
    let Ok(admitted) = net.admit(link, data.len(), false, listener) else {
        return;
    };
    let data: Arc<[u8]> = Arc::from(data);
    for at in std::iter::once(admitted.at).chain(admitted.duplicate_at) {
        *seq += 1;
        let _ = tx.send(Scheduled {
            at: Instant::from_std(at),
            seq: *seq,
            ordinal: admitted.ordinal,
            data: data.clone(),
            socket: socket.clone(),
            dest,
        });
    }
}

/// Aborts its tasks when dropped.
#[derive(Debug, Default)]
struct Tasks(Mutex<Vec<AbortHandle>>);

impl Tasks {
    fn add<T: 'static>(&self, handle: &JoinHandle<T>) {
        let mut tasks = self.0.lock().unwrap_or_else(|e| e.into_inner());
        tasks.retain(|t| !t.is_finished());
        tasks.push(handle.abort_handle());
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for h in self
            .0
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            h.abort();
        }
    }
}

/// A fault-injecting UDP relay for one ordered pair of endpoints.
///
/// Each source address that sends to the relay gets its own upstream socket,
/// so the far end sees a stable address per flow, which QUIC needs.
#[derive(Debug)]
pub struct UdpRelay {
    addr: SocketAddr,
    target: watch::Sender<Option<SocketAddr>>,
    flows: Flows,
    _tasks: Arc<Tasks>,
}

/// One source's flow: its upstream socket and when it last carried traffic.
#[derive(Debug)]
struct Flow {
    socket: Arc<UdpSocket>,
    last_active: Mutex<Instant>,
}

impl Flow {
    fn touch(&self) {
        *self.last_active.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn idle_for(&self) -> Duration {
        self.last_active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
    }
}

type Flows = Arc<Mutex<HashMap<SocketAddr, Arc<Flow>>>>;

impl UdpRelay {
    /// Start a relay carrying `from -> to` over `net`, forwarding to
    /// `target` (`None` until the far end listens). Needs a Tokio runtime.
    pub fn start(
        net: &FaultNet,
        from: &str,
        to: &str,
        target: Option<SocketAddr>,
    ) -> io::Result<Self> {
        Self::start_with_idle(net, from, to, target, UDP_FLOW_IDLE)
    }

    /// [`start`](Self::start), forgetting flows idle for `flow_idle`.
    pub fn start_with_idle(
        net: &FaultNet,
        from: &str,
        to: &str,
        target: Option<SocketAddr>,
        flow_idle: Duration,
    ) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::from_std(bind_udp_std()?)?);
        let addr = socket.local_addr()?;
        let (target_tx, target_rx) = watch::channel(target);
        let tasks = Arc::new(Tasks::default());
        let fwd = LinkId::new(from, to);
        let rev = fwd.reverse();

        let (fwd_tx, fwd_rx) = mpsc::unbounded_channel();
        let (rev_tx, rev_rx) = mpsc::unbounded_channel();
        tasks.add(&tokio::spawn(deliver_datagrams(
            net.clone(),
            fwd.clone(),
            target_rx.clone(),
            fwd_rx,
        )));
        tasks.add(&tokio::spawn(deliver_datagrams(
            net.clone(),
            rev.clone(),
            target_rx.clone(),
            rev_rx,
        )));

        let flows: Flows = Arc::default();
        let main = {
            let net = net.clone();
            let tasks_for_flows = Arc::downgrade(&tasks);
            let flows = flows.clone();
            async move {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                let mut seq = 0u64;
                loop {
                    let (n, src) = match socket.recv_from(&mut buf).await {
                        Ok(r) => r,
                        Err(e) if transient(&e) => continue,
                        Err(e) => {
                            tracing::warn!("udp relay {fwd}: {e}");
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    };
                    // Looked up and touched under the lock, so an expiring
                    // flow is either kept alive or gone, never half-used.
                    let existing = flows
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&src)
                        .inspect(|f| f.touch())
                        .cloned();
                    let flow = match existing {
                        Some(f) => f,
                        None => {
                            let Ok(u) = bind_udp_std().and_then(UdpSocket::from_std) else {
                                continue;
                            };
                            let f = Arc::new(Flow {
                                socket: Arc::new(u),
                                last_active: Mutex::new(Instant::now()),
                            });
                            flows
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(src, f.clone());
                            let task = tokio::spawn(upstream_loop(
                                net.clone(),
                                rev.clone(),
                                f.clone(),
                                flows.clone(),
                                flow_idle,
                                socket.clone(),
                                src,
                                rev_tx.clone(),
                            ));
                            match tasks_for_flows.upgrade() {
                                Some(t) => t.add(&task),
                                None => return,
                            }
                            f
                        }
                    };
                    flow.touch();
                    let upstream = flow.socket.clone();
                    let listener = target_rx.borrow().is_some();
                    shape_datagram(
                        &net,
                        &fwd,
                        &buf[..n],
                        listener,
                        &upstream,
                        None,
                        &mut seq,
                        &fwd_tx,
                    );
                }
            }
        };
        tasks.add(&tokio::spawn(main));
        Ok(Self {
            addr,
            target: target_tx,
            flows,
            _tasks: tasks,
        })
    }

    /// How many source flows the relay is carrying.
    pub fn flow_count(&self) -> usize {
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The address `from` sends to.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Point the relay at the far end's (new) address, or at nothing.
    pub fn set_target(&self, target: Option<SocketAddr>) {
        self.target.send_replace(target);
    }
}

/// Carries one flow's replies from the far end back to the flow's source,
/// and forgets the flow once it has been idle for `idle`.
#[allow(clippy::too_many_arguments)]
async fn upstream_loop(
    net: FaultNet,
    rev: LinkId,
    flow: Arc<Flow>,
    flows: Flows,
    idle: Duration,
    listen: Arc<UdpSocket>,
    src: SocketAddr,
    tx: mpsc::UnboundedSender<Scheduled>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut seq = 0u64;
    loop {
        let wait = idle
            .saturating_sub(flow.idle_for())
            .max(Duration::from_millis(1));
        let n = match tokio::time::timeout(wait, flow.socket.recv_from(&mut buf)).await {
            Err(_) => {
                let mut map = flows.lock().unwrap_or_else(|e| e.into_inner());
                if flow.idle_for() >= idle {
                    if map.get(&src).is_some_and(|f| Arc::ptr_eq(f, &flow)) {
                        map.remove(&src);
                    }
                    return;
                }
                continue;
            }
            Ok(Ok((n, _))) => n,
            Ok(Err(e)) if transient(&e) => continue,
            Ok(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        flow.touch();
        shape_datagram(
            &net,
            &rev,
            &buf[..n],
            true,
            &listen,
            Some(src),
            &mut seq,
            &tx,
        );
    }
}

/// A fault-injecting TCP relay for one ordered pair of endpoints.
///
/// While a link is down a connection stalls (or is closed, with
/// [`TcpOnDown::Reset`](crate::TcpOnDown::Reset)); a new connection waits for
/// the link before it reaches the far end. If nothing listens there, the
/// connection is closed at once, like a refused connect.
#[derive(Debug)]
pub struct TcpRelay {
    addr: SocketAddr,
    target: watch::Sender<Option<SocketAddr>>,
    task: JoinHandle<()>,
}

impl Drop for TcpRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TcpRelay {
    /// Start a relay carrying `from -> to` over `net`. Needs a Tokio runtime.
    pub fn start(
        net: &FaultNet,
        from: &str,
        to: &str,
        target: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let listener = TcpListener::from_std(bind_tcp_std()?)?;
        let addr = listener.local_addr()?;
        let (target_tx, target_rx) = watch::channel(target);
        let fwd = LinkId::new(from, to);
        let net = net.clone();
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((client, _)) = accepted else { continue };
                        conns.spawn(relay_connection(
                            net.clone(),
                            fwd.clone(),
                            target_rx.clone(),
                            client,
                        ));
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
        });
        Ok(Self {
            addr,
            target: target_tx,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn set_target(&self, target: Option<SocketAddr>) {
        self.target.send_replace(target);
    }
}

async fn relay_connection(
    net: FaultNet,
    fwd: LinkId,
    mut target: watch::Receiver<Option<SocketAddr>>,
    client: TcpStream,
) {
    let rev = fwd.reverse();
    // Like a SYN on a cut cable: nothing happens until the link is back.
    net.wait_passable(&fwd).await;
    let Some(dest) = *target.borrow_and_update() else {
        return; // nothing listening: refused
    };
    let Ok(server) = TcpStream::connect(dest).await else {
        return;
    };
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);
    let epochs = (net.reset_epoch(&fwd), net.reset_epoch(&rev));
    let (cr, cw) = client.into_split();
    let (sr, sw) = server.into_split();
    let pumps = async {
        tokio::join!(
            pump(net.clone(), fwd.clone(), cr, sw),
            pump(net.clone(), rev.clone(), sr, cw)
        )
    };
    let reset = async {
        let mut rx = net.subscribe();
        loop {
            if (net.reset_epoch(&fwd), net.reset_epoch(&rev)) != epochs {
                return;
            }
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::select! {
        _ = pumps => {}
        () = reset => {} // dropping the halves closes both sockets
    }
}

/// Copy one direction of a TCP connection through `link`.
async fn pump(net: FaultNet, link: LinkId, mut r: OwnedReadHalf, mut w: OwnedWriteHalf) {
    let (tx, mut rx) = mpsc::channel::<(Instant, u64, Vec<u8>)>(64);
    let reader = {
        let net = net.clone();
        let link = link.clone();
        async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                // Read in slices of about 20 ms at the cap, so pacing is smooth.
                let chunk = net
                    .bandwidth(&link)
                    .map_or(buf.len(), |rate| (rate as usize / 50).clamp(256, buf.len()));
                let n = match r.read(&mut buf[..chunk]).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                net.wait_passable(&link).await;
                let Ok(admitted) = net.admit(&link, n, true, true) else {
                    unreachable!("stream chunks are never dropped");
                };
                let item = (
                    Instant::from_std(admitted.at),
                    admitted.ordinal,
                    buf[..n].to_vec(),
                );
                if tx.send(item).await.is_err() {
                    break;
                }
                // Flow control: stop reading while more than 50 ms of data
                // waits for the capped wire, as a TCP window would.
                let backlog = net.backlog_time(&link);
                if backlog > Duration::from_millis(50) {
                    tokio::time::sleep(backlog - Duration::from_millis(50)).await;
                }
            }
        }
    };
    let writer = async move {
        while let Some((at, ordinal, data)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            // Nothing crosses a cut cable; the stream resumes when it heals.
            net.wait_passable(&link).await;
            if w.write_all(&data).await.is_err() {
                return;
            }
            net.release(&link, ordinal, data.len(), true);
        }
        let _ = w.shutdown().await;
    };
    tokio::join!(reader, writer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Seed;

    #[tokio::test]
    async fn udp_relay_round_trips_and_retargets() {
        let net = FaultNet::new(Seed(1));
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpRelay::start(&net, "a", "b", Some(server.local_addr().unwrap())).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"hi", relay.local_addr()).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hi");
        server.send_to(b"yo", from).await.unwrap();
        let (n, back) = client.recv_from(&mut buf).await.unwrap();
        assert_eq!((&buf[..n], back), (&b"yo"[..], relay.local_addr()));

        // The far end moves; the relay's address doesn't.
        let server2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        relay.set_target(Some(server2.local_addr().unwrap()));
        client.send_to(b"again", relay.local_addr()).await.unwrap();
        let (n, _) = server2.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"again");
        assert_eq!(net.stats("a", "b").packets_out, 2);
        assert_eq!(net.stats("b", "a").packets_out, 1);
    }

    #[tokio::test]
    async fn idle_udp_flows_are_forgotten_and_come_back() {
        let net = FaultNet::new(Seed(1));
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpRelay::start_with_idle(
            &net,
            "a",
            "b",
            Some(server.local_addr().unwrap()),
            Duration::from_millis(100),
        )
        .unwrap();
        let mut buf = [0u8; 16];
        for i in 0..3u8 {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.send_to(&[i], relay.local_addr()).await.unwrap();
            let (_, from) = server.recv_from(&mut buf).await.unwrap();
            server.send_to(&[i], from).await.unwrap();
            client.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[0], i);
        }
        assert_eq!(relay.flow_count(), 3);
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(relay.flow_count(), 0, "idle flows are dropped");
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"z", relay.local_addr()).await.unwrap();
        server.recv_from(&mut buf).await.unwrap();
        assert_eq!(relay.flow_count(), 1, "and a new one starts on demand");
    }

    #[tokio::test]
    async fn tcp_relay_carries_a_stream_both_ways() {
        let net = FaultNet::new(Seed(1));
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpRelay::start(&net, "a", "b", Some(server.local_addr().unwrap())).unwrap();
        let mut client = TcpStream::connect(relay.local_addr()).await.unwrap();
        let (mut conn, _) = server.accept().await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        conn.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(conn);
        assert_eq!(client.read(&mut buf).await.unwrap(), 0, "close propagates");
    }
}
