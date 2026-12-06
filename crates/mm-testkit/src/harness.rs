//! The multi-node harness: start nodes as in-process tasks or as separate
//! processes, wire every pair through fault-injecting relays, stop and
//! restart them, and wait for conditions with the fault report at hand.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

use crate::log::FaultKind;
use crate::net::FaultNet;
use crate::profile::LinkProfile;
use crate::relay::{TcpRelay, UdpRelay, bind_tcp_std, bind_udp_std};
use crate::rng::Seed;
use crate::wait::{self, Timeout};

/// The transport a listener or relay carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// Datagrams: QUIC between nodes.
    Udp,
    Tcp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "udp" => Some(Self::Udp),
            "tcp" => Some(Self::Tcp),
            _ => None,
        }
    }
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Environment variable a process node finds its name in.
pub const NODE_NAME_ENV: &str = "MM_NODE_NAME";
/// Line a process node prints on stdout for each socket it listens on:
/// `MM-LISTEN <udp|tcp> <addr>`.
pub const LISTEN_LINE: &str = "MM-LISTEN";
/// Line the harness writes to a process node's stdin for each peer it can
/// reach: `MM-PEER <name> <udp|tcp> <relay addr>`.
pub const PEER_LINE: &str = "MM-PEER";

/// Lines of output kept per process node.
const OUTPUT_LINES: usize = 200;

type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
type TaskFactory = Arc<dyn Fn(NodeCtx) -> BoxFuture + Send + Sync>;
type CommandFactory = Arc<dyn Fn() -> Command + Send + Sync>;

enum Kind {
    Task(TaskFactory),
    Process(CommandFactory),
    /// Driven by the test itself through its [`NodeCtx`].
    External,
}

struct NodeEntry {
    kind: Kind,
    tasks: Vec<AbortHandle>,
    child: Option<Child>,
    stdin: Option<mpsc::UnboundedSender<String>>,
    output: Arc<Mutex<VecDeque<String>>>,
    running: bool,
}

enum Relay {
    Udp(UdpRelay),
    Tcp(TcpRelay),
}

impl Relay {
    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Udp(r) => r.local_addr(),
            Self::Tcp(r) => r.local_addr(),
        }
    }

    fn set_target(&self, target: Option<SocketAddr>) {
        match self {
            Self::Udp(r) => r.set_target(target),
            Self::Tcp(r) => r.set_target(target),
        }
    }
}

#[derive(Default)]
struct MeshState {
    nodes: BTreeMap<String, NodeEntry>,
    listeners: BTreeMap<(String, Proto), SocketAddr>,
    relays: BTreeMap<(String, String, Proto), Relay>,
}

struct MeshInner {
    net: FaultNet,
    state: Mutex<MeshState>,
}

impl Drop for MeshInner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for node in state.nodes.values_mut() {
            for t in node.tasks.drain(..) {
                t.abort();
            }
            // Children are spawned with kill_on_drop.
        }
    }
}

/// Builds a [`Mesh`].
#[derive(Debug, Default)]
pub struct MeshBuilder {
    seed: Option<Seed>,
    default_profile: LinkProfile,
}

impl MeshBuilder {
    /// Fix the seed. Without this, `MM_TEST_SEED` or a built-in default.
    pub fn seed(mut self, seed: Seed) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The profile of every link not configured otherwise.
    pub fn default_profile(mut self, profile: LinkProfile) -> Self {
        self.default_profile = profile;
        self
    }

    pub fn build(self) -> Mesh {
        let seed = self.seed.unwrap_or_default();
        // Shown by the test runner only when the test fails.
        eprintln!(
            "mm-testkit: fault seed {seed} (replay with {}={seed})",
            crate::rng::SEED_ENV
        );
        Mesh {
            inner: Arc::new(MeshInner {
                net: FaultNet::with_default_profile(seed, self.default_profile),
                state: Mutex::new(MeshState::default()),
            }),
        }
    }
}

/// A set of named nodes whose every connection runs through a [`FaultNet`].
///
/// Every node that listens (by [`NodeCtx::bind_udp`] or a process's
/// `MM-LISTEN` line) gets a relay from each other node; a node reaches a
/// peer only through [`NodeCtx::peer`], never the peer's real address, so
/// every packet crosses the simulated link between the two.
///
/// Must be used inside a Tokio runtime. Dropping it stops every node.
#[derive(Clone)]
pub struct Mesh {
    inner: Arc<MeshInner>,
}

impl fmt::Debug for Mesh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mesh")
            .field("seed", &self.inner.net.seed())
            .field("nodes", &self.nodes())
            .finish()
    }
}

impl Default for Mesh {
    fn default() -> Self {
        Self::new()
    }
}

impl Mesh {
    pub fn builder() -> MeshBuilder {
        MeshBuilder::default()
    }

    /// A mesh with perfect links and the default seed.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// The simulated network, to change links, partitions and schedules.
    pub fn net(&self) -> &FaultNet {
        &self.inner.net
    }

    fn lock(&self) -> MutexGuard<'_, MeshState> {
        lock(&self.inner)
    }

    /// Names of all nodes, sorted.
    pub fn nodes(&self) -> Vec<String> {
        self.lock().nodes.keys().cloned().collect()
    }

    pub fn is_running(&self, name: &str) -> bool {
        self.lock().nodes.get(name).is_some_and(|n| n.running)
    }

    fn ctx(&self, name: &str) -> NodeCtx {
        NodeCtx {
            name: name.to_string(),
            mesh: Arc::downgrade(&self.inner),
            net: self.inner.net.clone(),
        }
    }

    fn add(&self, name: &str, kind: Kind) -> io::Result<()> {
        let mut state = self.lock();
        if state.nodes.contains_key(name) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("node {name} already exists"),
            ));
        }
        state.nodes.insert(
            name.to_string(),
            NodeEntry {
                kind,
                tasks: Vec::new(),
                child: None,
                stdin: None,
                output: Arc::default(),
                running: false,
            },
        );
        // Relays from the newcomer to everyone already listening.
        let targets: Vec<((String, Proto), SocketAddr)> = state
            .listeners
            .iter()
            .filter(|((n, _), _)| n != name)
            .map(|(k, a)| (k.clone(), *a))
            .collect();
        for ((to, proto), addr) in targets {
            ensure_relay(&self.inner.net, &mut state, name, &to, proto, Some(addr))?;
        }
        Ok(())
    }

    /// Add a node the test drives itself: use the returned context to bind
    /// sockets and find peers, from the test body or tasks of its own.
    /// Handy for clients.
    pub fn add_external(&self, name: &str) -> io::Result<NodeCtx> {
        self.add(name, Kind::External)?;
        self.lock().nodes.get_mut(name).expect("just added").running = true;
        self.inner
            .net
            .node_event(FaultKind::NodeStarted { node: name.into() });
        Ok(self.ctx(name))
    }

    /// Add and start an in-process node. `run` gets the node's context and
    /// runs until the node is stopped; [`start`](Self::start) calls it
    /// again. Work the node spawns must go through [`NodeCtx::spawn`] so a
    /// stop ends it too.
    pub fn add_task<F, Fut>(&self, name: &str, run: F) -> io::Result<()>
    where
        F: Fn(NodeCtx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let factory: TaskFactory = Arc::new(move |ctx| Box::pin(run(ctx)));
        self.add(name, Kind::Task(factory))?;
        self.start(name)
    }

    /// Add and start a node as a separate process. `command` builds the
    /// command line; it runs again on each [`start`](Self::start). The
    /// process talks to the harness over stdin and stdout, as the crate
    /// docs describe.
    pub fn add_process<F>(&self, name: &str, command: F) -> io::Result<()>
    where
        F: Fn() -> Command + Send + Sync + 'static,
    {
        self.add(name, Kind::Process(Arc::new(command)))?;
        self.start(name)
    }

    /// Start a stopped node again. Its listeners come back on new ports
    /// behind the same relay addresses, so peers need no new addresses.
    pub fn start(&self, name: &str) -> io::Result<()> {
        let mut state = self.lock();
        let peers = peer_lines(&state, name);
        let Some(node) = state.nodes.get_mut(name) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no node {name}"),
            ));
        };
        if node.running {
            return Ok(());
        }
        match &node.kind {
            Kind::External => {}
            Kind::Task(factory) => {
                let fut = factory(self.ctx(name));
                node.tasks.push(tokio::spawn(fut).abort_handle());
            }
            Kind::Process(factory) => {
                let mut cmd = factory();
                cmd.env(NODE_NAME_ENV, name)
                    .env(
                        crate::rng::SEED_ENV,
                        self.inner.net.seed().derive(&["node", name]).to_string(),
                    )
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true);
                let mut child = cmd.spawn()?;
                let stdout = child.stdout.take().expect("piped");
                let stderr = child.stderr.take().expect("piped");
                let mut stdin = child.stdin.take().expect("piped");
                let (tx, mut rx) = mpsc::unbounded_channel::<String>();
                for line in peers {
                    let _ = tx.send(line);
                }
                node.tasks.push(
                    tokio::spawn(async move {
                        while let Some(line) = rx.recv().await {
                            if stdin.write_all(line.as_bytes()).await.is_err()
                                || stdin.write_all(b"\n").await.is_err()
                                || stdin.flush().await.is_err()
                            {
                                return;
                            }
                        }
                    })
                    .abort_handle(),
                );
                let out = node.output.clone();
                let mesh = Arc::downgrade(&self.inner);
                let node_name = name.to_string();
                node.tasks.push(
                    tokio::spawn(async move {
                        let mut lines = BufReader::new(stdout).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            if let Some((proto, addr)) = parse_listen(&line)
                                && let Some(inner) = mesh.upgrade()
                            {
                                let _ = register_listener(&inner, &node_name, proto, addr);
                            }
                            push_line(&out, line);
                        }
                    })
                    .abort_handle(),
                );
                let out = node.output.clone();
                node.tasks.push(
                    tokio::spawn(async move {
                        let mut lines = BufReader::new(stderr).lines();
                        while let Ok(Some(line)) = lines.next_line().await {
                            push_line(&out, line);
                        }
                    })
                    .abort_handle(),
                );
                node.child = Some(child);
                node.stdin = Some(tx);
            }
        }
        node.running = true;
        drop(state);
        self.inner
            .net
            .node_event(FaultKind::NodeStarted { node: name.into() });
        Ok(())
    }

    /// Stop a node: abort its tasks or kill its process. Its listeners go
    /// away, so packets sent to it are dropped as having no listener.
    pub async fn stop(&self, name: &str) {
        let child = {
            let mut state = self.lock();
            let Some(node) = state.nodes.get_mut(name) else {
                return;
            };
            if !node.running {
                return;
            }
            node.running = false;
            node.stdin = None;
            for t in node.tasks.drain(..) {
                t.abort();
            }
            let child = node.child.take();
            clear_listeners(&mut state, name);
            child
        };
        if let Some(mut child) = child {
            let _ = child.kill().await;
        }
        self.inner
            .net
            .node_event(FaultKind::NodeStopped { node: name.into() });
    }

    /// Stop and start a node.
    pub async fn restart(&self, name: &str) -> io::Result<()> {
        self.stop(name).await;
        self.start(name)
    }

    /// Stop every node.
    pub async fn shutdown(&self) {
        for name in self.nodes() {
            self.stop(&name).await;
        }
    }

    /// Pull a node's cable or plug it back in: it keeps running, but every
    /// link to and from it is down while offline.
    pub fn set_offline(&self, name: &str, offline: bool) {
        self.inner.net.set_offline(name, offline);
    }

    /// The relay address `from` uses to reach `to` over `proto`.
    pub fn peer_addr(&self, from: &str, to: &str, proto: Proto) -> Option<SocketAddr> {
        self.lock()
            .relays
            .get(&(from.to_string(), to.to_string(), proto))
            .map(Relay::local_addr)
    }

    /// Where a node really listens (not through a relay).
    pub fn listen_addr(&self, name: &str, proto: Proto) -> Option<SocketAddr> {
        self.lock()
            .listeners
            .get(&(name.to_string(), proto))
            .copied()
    }

    /// Wait until `name` listens on `proto`.
    pub async fn wait_listening(
        &self,
        name: &str,
        proto: Proto,
        timeout: Duration,
    ) -> Result<SocketAddr, Timeout> {
        let what = format!("{name} to listen on {proto}");
        let r = wait::wait_for(timeout, &what, || {
            std::future::ready(self.listen_addr(name, proto))
        })
        .await;
        r.map_err(|e| self.explain(e))
    }

    /// Lines a process node printed (stdout and stderr), oldest first.
    pub fn output(&self, name: &str) -> Vec<String> {
        self.lock().nodes.get(name).map_or_else(Vec::new, |n| {
            lock_lines(&n.output).iter().cloned().collect()
        })
    }

    /// The fault report: seed, per-link counters, recent faults, and the
    /// tail of each process node's output.
    pub fn report(&self) -> String {
        let mut out = self.inner.net.report(60);
        let state = self.lock();
        for (name, node) in &state.nodes {
            let lines = lock_lines(&node.output);
            if lines.is_empty() {
                continue;
            }
            out += &format!("--- output of {name} (last lines) ---\n");
            let skip = lines.len().saturating_sub(15);
            for line in lines.iter().skip(skip) {
                out += &format!("{line}\n");
            }
        }
        out
    }

    fn explain(&self, mut e: Timeout) -> Timeout {
        e.context = self.report();
        e
    }

    /// [`wait::wait_until`], with the fault report in the error.
    pub async fn wait_until(
        &self,
        timeout: Duration,
        what: &str,
        cond: impl FnMut() -> bool,
    ) -> Result<(), Timeout> {
        wait::wait_until(timeout, what, cond)
            .await
            .map_err(|e| self.explain(e))
    }

    /// [`wait::wait_for`], with the fault report in the error.
    pub async fn wait_for<T, F, Fut>(
        &self,
        timeout: Duration,
        what: &str,
        probe: F,
    ) -> Result<T, Timeout>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<T>>,
    {
        wait::wait_for(timeout, what, probe)
            .await
            .map_err(|e| self.explain(e))
    }
}

fn lock(inner: &MeshInner) -> MutexGuard<'_, MeshState> {
    inner.state.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_lines(lines: &Mutex<VecDeque<String>>) -> MutexGuard<'_, VecDeque<String>> {
    lines.lock().unwrap_or_else(|e| e.into_inner())
}

fn push_line(out: &Mutex<VecDeque<String>>, line: String) {
    let mut out = lock_lines(out);
    if out.len() == OUTPUT_LINES {
        out.pop_front();
    }
    out.push_back(line);
}

fn parse_listen(line: &str) -> Option<(Proto, SocketAddr)> {
    let mut parts = line.split_whitespace();
    (parts.next()? == LISTEN_LINE).then_some(())?;
    let proto = Proto::parse(parts.next()?)?;
    let addr = parts.next()?.parse().ok()?;
    Some((proto, addr))
}

fn peer_line(to: &str, proto: Proto, addr: SocketAddr) -> String {
    format!("{PEER_LINE} {to} {proto} {addr}")
}

fn peer_lines(state: &MeshState, from: &str) -> Vec<String> {
    state
        .relays
        .iter()
        .filter(|((f, _, _), _)| f == from)
        .map(|((_, to, proto), r)| peer_line(to, *proto, r.local_addr()))
        .collect()
}

/// Make sure a `from -> to` relay exists and points at `target`.
fn ensure_relay(
    net: &FaultNet,
    state: &mut MeshState,
    from: &str,
    to: &str,
    proto: Proto,
    target: Option<SocketAddr>,
) -> io::Result<()> {
    let key = (from.to_string(), to.to_string(), proto);
    if let Some(relay) = state.relays.get(&key) {
        relay.set_target(target);
        return Ok(());
    }
    let relay = match proto {
        Proto::Udp => Relay::Udp(UdpRelay::start(net, from, to, target)?),
        Proto::Tcp => Relay::Tcp(TcpRelay::start(net, from, to, target)?),
    };
    let line = peer_line(to, proto, relay.local_addr());
    state.relays.insert(key, relay);
    if let Some(stdin) = state.nodes.get(from).and_then(|n| n.stdin.as_ref()) {
        let _ = stdin.send(line);
    }
    Ok(())
}

fn register_listener(
    inner: &MeshInner,
    name: &str,
    proto: Proto,
    addr: SocketAddr,
) -> io::Result<()> {
    let mut state = lock(inner);
    state.listeners.insert((name.to_string(), proto), addr);
    let others: Vec<String> = state.nodes.keys().filter(|n| *n != name).cloned().collect();
    for from in others {
        ensure_relay(&inner.net, &mut state, &from, name, proto, Some(addr))?;
    }
    Ok(())
}

fn clear_listeners(state: &mut MeshState, name: &str) {
    state.listeners.retain(|(n, _), _| n != name);
    for ((_, to, _), relay) in &state.relays {
        if to == name {
            relay.set_target(None);
        }
    }
}

/// A node's handle on the mesh: bind sockets that peers can reach, look up
/// peers, and spawn work that stops with the node.
#[derive(Clone)]
pub struct NodeCtx {
    name: String,
    mesh: Weak<MeshInner>,
    net: FaultNet,
}

impl fmt::Debug for NodeCtx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCtx").field("name", &self.name).finish()
    }
}

fn gone() -> io::Error {
    io::Error::other("the mesh was dropped")
}

impl NodeCtx {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn net(&self) -> &FaultNet {
        &self.net
    }

    /// This node's own seed, derived from the run's: use it for any
    /// randomness in the node so runs replay.
    pub fn seed(&self) -> u64 {
        self.net.seed().derive(&["node", &self.name])
    }

    fn register(&self, proto: Proto, addr: SocketAddr) -> io::Result<()> {
        let inner = self.mesh.upgrade().ok_or_else(gone)?;
        register_listener(&inner, &self.name, proto, addr)
    }

    /// Bind this node's UDP listener on loopback. Peers reach it through
    /// their relays from then on. One per node: a second replaces the first.
    pub fn bind_udp(&self) -> io::Result<UdpSocket> {
        UdpSocket::from_std(self.bind_udp_std()?)
    }

    /// [`bind_udp`](Self::bind_udp) as a std socket (non-blocking), for
    /// libraries such as quinn that take one.
    pub fn bind_udp_std(&self) -> io::Result<std::net::UdpSocket> {
        let socket = bind_udp_std()?;
        self.register(Proto::Udp, socket.local_addr()?)?;
        Ok(socket)
    }

    /// Bind this node's TCP listener on loopback.
    pub fn bind_tcp(&self) -> io::Result<TcpListener> {
        let listener = bind_tcp_std()?;
        self.register(Proto::Tcp, listener.local_addr()?)?;
        TcpListener::from_std(listener)
    }

    /// The address to send to for reaching `to`: a relay that carries the
    /// traffic over the simulated link. `None` until `to` listens.
    pub fn peer(&self, to: &str, proto: Proto) -> Option<SocketAddr> {
        let inner = self.mesh.upgrade()?;
        let state = lock(&inner);
        state
            .relays
            .get(&(self.name.clone(), to.to_string(), proto))
            .map(Relay::local_addr)
    }

    /// Every peer this node can reach over `proto`, with relay addresses.
    pub fn peers(&self, proto: Proto) -> Vec<(String, SocketAddr)> {
        let Some(inner) = self.mesh.upgrade() else {
            return Vec::new();
        };
        let state = lock(&inner);
        state
            .relays
            .iter()
            .filter(|((from, _, p), _)| *from == self.name && *p == proto)
            .map(|((_, to, _), r)| (to.clone(), r.local_addr()))
            .collect()
    }

    /// Wait until `to` listens on `proto`, and return its relay address.
    pub async fn wait_peer(
        &self,
        to: &str,
        proto: Proto,
        timeout: Duration,
    ) -> Result<SocketAddr, Timeout> {
        let what = format!("{} to see peer {to} on {proto}", self.name);
        wait::wait_for(timeout, &what, || std::future::ready(self.peer(to, proto))).await
    }

    /// Spawn work belonging to this node; it is aborted when the node stops.
    pub fn spawn<F>(&self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let handle = tokio::spawn(fut);
        if let Some(inner) = self.mesh.upgrade() {
            let mut state = lock(&inner);
            if let Some(node) = state.nodes.get_mut(&self.name) {
                node.tasks.retain(|t| !t.is_finished());
                node.tasks.push(handle.abort_handle());
                return;
            }
        }
        handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_listen_lines() {
        assert_eq!(
            parse_listen("MM-LISTEN udp 127.0.0.1:4650"),
            Some((Proto::Udp, "127.0.0.1:4650".parse().unwrap()))
        );
        assert_eq!(parse_listen("MM-LISTEN quic 127.0.0.1:1"), None);
        assert_eq!(parse_listen("hello"), None);
    }

    #[tokio::test]
    async fn relays_appear_for_every_pair_and_survive_restarts() {
        let mesh = Mesh::builder().seed(Seed(3)).build();
        let a = mesh.add_external("a").unwrap();
        mesh.add_task("b", |ctx| async move {
            let _sock = ctx.bind_udp().unwrap();
            std::future::pending::<()>().await;
        })
        .unwrap();
        let relay = a
            .wait_peer("b", Proto::Udp, Duration::from_secs(5))
            .await
            .unwrap();
        let first = mesh.listen_addr("b", Proto::Udp).unwrap();
        // A node added later gets relays too.
        let c = mesh.add_external("c").unwrap();
        assert!(c.peer("b", Proto::Udp).is_some());
        assert_eq!(c.peers(Proto::Udp).len(), 1);

        mesh.stop("b").await;
        assert_eq!(mesh.listen_addr("b", Proto::Udp), None);
        mesh.start("b").unwrap();
        mesh.wait_listening("b", Proto::Udp, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(
            a.peer("b", Proto::Udp),
            Some(relay),
            "relay address is stable"
        );
        let _ = first;
        assert!(mesh.add_external("a").is_err());
    }
}
