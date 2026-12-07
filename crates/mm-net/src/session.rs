//! QUIC endpoints and authenticated sessions (design §8).
//!
//! A [`Transport`] owns one UDP socket and one QUIC endpoint, both client
//! and server. [`Transport::dial`] and [`Transport::admit`] return a
//! [`Session`] only after the [`Authenticator`] has proven both identities;
//! a peer that fails gets a generic refusal (close 0x10, empty reason,
//! after a random 200–800 ms) and no data. Every request uses its own
//! bidirectional stream: one request frame, then FIN; the responder writes
//! one or more response frames, then FIN (§8.5).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, ConnectionError, RecvStream, SendStream, VarInt};

use crate::PeerId;
use crate::auth::{AuthError, Authenticator, auth_timeout};
use crate::cbor::{CborError, Value};
use crate::frame::{self, ABSOLUTE_MAX_FRAME, FrameError};
use crate::link::{LinkClass, LinkEstimate, LinkSettings};
use crate::rng::Rng;
use crate::rpc::{Request, Response, close};
use crate::tls::{self, TlsError};

/// Endpoint-wide settings.
#[derive(Clone, Debug)]
pub struct EndpointSettings {
    /// ALPN, the Charter's `alpn` (design §8.1).
    pub alpn: Vec<u8>,
    /// QUIC settings for accepted connections. The server cannot know a
    /// peer's link before it authenticates, so it uses a cautious initial
    /// RTT (1 s) and the longest idle timeout (600 s); the smaller of the
    /// two sides' idle timeouts applies (design §14.1 notes).
    pub server_link: LinkSettings,
    /// Bidirectional streams a peer may have open at once (`max_streams`).
    pub max_streams: u32,
    /// Lower bound of `auth_timeout` (design §8.3).
    pub auth_timeout_min: Duration,
    /// Further protocols the server side accepts besides `alpn` (a node
    /// accepts devices on [`crate::DEVICE_ALPN`]). The authenticator
    /// reads which one a connection chose.
    pub extra_alpns: Vec<Vec<u8>>,
    /// Refusals delay a random time in this range before closing.
    pub refusal_delay: (Duration, Duration),
    /// More than this many refusals a minute from one source address (IP
    /// and port)...
    pub refusals_per_minute: usize,
    /// ...or more than this many from one host, whatever its ports (an IPv4
    /// address, or an IPv6 /64, which one machine can hold whole), so a
    /// peer cannot step around the limit by changing its source port...
    pub refusals_per_minute_per_host: usize,
    /// ...and that address, or that host, is ignored for this long.
    pub refusal_block: Duration,
}

impl EndpointSettings {
    pub fn new(alpn: impl Into<Vec<u8>>) -> Self {
        let mut server_link = LinkClass::Wan.settings();
        server_link.initial_rtt = Duration::from_secs(1);
        server_link.idle_timeout = Duration::from_secs(600);
        Self {
            alpn: alpn.into(),
            server_link,
            max_streams: 64,
            auth_timeout_min: Duration::from_secs(10),
            extra_alpns: Vec::new(),
            refusal_delay: (Duration::from_millis(200), Duration::from_millis(800)),
            refusals_per_minute: 5,
            refusals_per_minute_per_host: 20,
            refusal_block: Duration::from_secs(600),
        }
    }
}

/// Why a dial failed.
#[derive(Debug)]
pub enum DialError {
    Connect(String),
    Auth(AuthError),
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect failed: {e}"),
            Self::Auth(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for DialError {}

/// Why an incoming connection was not admitted.
#[derive(Debug)]
pub enum AdmitError {
    /// The source address is blocked after repeated refusals; ignored.
    Blocked,
    Handshake(String),
    Auth(AuthError),
}

impl fmt::Display for AdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("source address blocked after repeated refusals"),
            Self::Handshake(e) => write!(f, "QUIC handshake failed: {e}"),
            Self::Auth(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AdmitError {}

/// Why a request failed.
#[derive(Debug)]
pub enum CallError {
    /// The connection is gone.
    Connection(ConnectionError),
    /// The stream failed (reset, stopped, or a write failed).
    Stream(String),
    Frame(FrameError),
    Malformed(CborError),
    /// No response (or no further frame) in time.
    Timeout,
    /// The stream ended without a response.
    NoResponse,
}

impl CallError {
    /// True when the session itself is lost, not just this request.
    pub fn is_connection_lost(&self) -> bool {
        matches!(self, Self::Connection(_))
    }
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(e) => write!(f, "connection lost: {e}"),
            Self::Stream(e) => write!(f, "stream failed: {e}"),
            Self::Frame(e) => write!(f, "{e}"),
            Self::Malformed(e) => write!(f, "malformed message: {e}"),
            Self::Timeout => f.write_str("request timed out"),
            Self::NoResponse => f.write_str("stream ended without a response"),
        }
    }
}

impl std::error::Error for CallError {}

impl From<ConnectionError> for CallError {
    fn from(e: ConnectionError) -> Self {
        Self::Connection(e)
    }
}

impl From<CborError> for CallError {
    fn from(e: CborError) -> Self {
        Self::Malformed(e)
    }
}

impl From<FrameError> for CallError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Io(ref io) => match io
                .get_ref()
                .and_then(|i| i.downcast_ref::<quinn::ReadError>())
            {
                Some(quinn::ReadError::ConnectionLost(c)) => Self::Connection(c.clone()),
                _ => Self::Frame(e),
            },
            other => Self::Frame(other),
        }
    }
}

fn write_err(e: io::Error) -> CallError {
    if let Some(quinn::WriteError::ConnectionLost(c)) = e
        .get_ref()
        .and_then(|i| i.downcast_ref::<quinn::WriteError>())
    {
        return CallError::Connection(c.clone());
    }
    CallError::Stream(e.to_string())
}

/// Where refusals are counted (design §8.3 "per source address"): each
/// whole socket address, and each host. Peers behind one NAT or relay host
/// share an IP, so the host gets a higher bound than one address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Source {
    Addr(SocketAddr),
    Host(IpAddr),
}

/// The host part of an address: an IPv4 address (also when mapped into
/// IPv6), or the /64 prefix of an IPv6 address.
fn host_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6((u128::from(v6) & !((1u128 << 64) - 1)).into()),
        },
    }
}

#[derive(Debug, Default)]
struct Abuse {
    refusals: HashMap<Source, VecDeque<Instant>>,
    blocked: HashMap<Source, Instant>,
    last_prune: Option<Instant>,
    /// Times a whole host was blocked (its bound, not one address's).
    hosts_blocked: u64,
}

/// Above this many sources the tables are swept for stale entries, at most
/// once a second.
const ABUSE_SWEEP_AT: usize = 4096;
/// Hard bound on counted sources: past it, the counts start over (blocks
/// already made stay).
const ABUSE_MAX_SOURCES: usize = 65_536;

impl Abuse {
    fn sources(addr: SocketAddr) -> [Source; 2] {
        [Source::Addr(addr), Source::Host(host_of(addr.ip()))]
    }

    /// Whether connections from `addr` are dropped now: the address or its
    /// host is blocked.
    fn is_blocked(&mut self, addr: SocketAddr, now: Instant) -> bool {
        let mut blocked = false;
        for src in Self::sources(addr) {
            match self.blocked.get(&src) {
                Some(until) if *until > now => blocked = true,
                Some(_) => {
                    self.blocked.remove(&src);
                }
                None => {}
            }
        }
        blocked
    }

    /// Counts one refusal against `addr` and its host, and blocks whichever
    /// is past its bound for the last minute.
    fn record(&mut self, addr: SocketAddr, now: Instant, settings: &EndpointSettings) {
        for src in Self::sources(addr) {
            let bound = match src {
                Source::Addr(_) => settings.refusals_per_minute,
                Source::Host(_) => settings.refusals_per_minute_per_host,
            };
            let times = self.refusals.entry(src).or_default();
            times.push_back(now);
            while times
                .front()
                .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
            {
                times.pop_front();
            }
            if times.len() > bound {
                times.clear();
                self.blocked.insert(src, now + settings.refusal_block);
                if matches!(src, Source::Host(_)) {
                    self.hosts_blocked += 1;
                }
            }
        }
        self.sweep(now);
    }

    /// Keeps the tables small: sources with no refusal in the last minute
    /// and blocks that have run out are dropped.
    fn sweep(&mut self, now: Instant) {
        if self.refusals.len() + self.blocked.len() <= ABUSE_SWEEP_AT
            || self
                .last_prune
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.last_prune = Some(now);
        let minute = Duration::from_secs(60);
        self.refusals.retain(|_, t| {
            t.back()
                .is_some_and(|last| now.duration_since(*last) <= minute)
        });
        self.blocked.retain(|_, until| *until > now);
        if self.refusals.len() > ABUSE_MAX_SOURCES {
            self.refusals.clear();
        }
    }
}

/// One QUIC endpoint with its authenticator.
pub struct Transport {
    endpoint: quinn::Endpoint,
    auth: Arc<dyn Authenticator>,
    settings: EndpointSettings,
    client_crypto: Arc<QuicClientConfig>,
    abuse: Mutex<Abuse>,
    rng: Mutex<Rng>,
    next_id: AtomicU64,
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("local", &self.auth.local_id())
            .field("addr", &self.endpoint.local_addr().ok())
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Transport {
    /// Starts an endpoint on `socket` (bind it first; in tests the harness
    /// hands one out). Needs a Tokio runtime.
    pub fn new(
        socket: std::net::UdpSocket,
        settings: EndpointSettings,
        auth: Arc<dyn Authenticator>,
        seed: u64,
    ) -> Result<Self, TransportError> {
        let server = Self::server_config(&settings)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(TransportError::Io)?;
        let client_crypto = tls::client_crypto(&settings.alpn)?;
        Ok(Self {
            endpoint,
            auth,
            settings,
            client_crypto,
            abuse: Mutex::default(),
            rng: Mutex::new(Rng::new(seed)),
            next_id: AtomicU64::new(1),
        })
    }

    fn server_config(settings: &EndpointSettings) -> Result<quinn::ServerConfig, TransportError> {
        let mut alpns = vec![settings.alpn.clone()];
        alpns.extend(settings.extra_alpns.iter().cloned());
        let mut server = quinn::ServerConfig::with_crypto(tls::server_crypto_multi(&alpns)?);
        server
            .transport_config(settings.server_link.transport(settings.max_streams))
            .migration(true);
        Ok(server)
    }

    pub fn local_id(&self) -> PeerId {
        self.auth.local_id()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn settings(&self) -> &EndpointSettings {
        &self.settings
    }

    /// Replaces the ephemeral server certificate (every 24 h, design §8.1).
    /// Existing connections are unaffected.
    pub fn rotate_certificate(&self) -> Result<(), TransportError> {
        self.endpoint
            .set_server_config(Some(Self::server_config(&self.settings)?));
        Ok(())
    }

    /// Closes every connection.
    pub fn shutdown(&self) {
        self.endpoint
            .close(VarInt::from_u32(close::SHUTTING_DOWN), b"");
    }

    /// Dials `addr`, expecting `expected` there, with `link`'s settings.
    pub async fn dial(
        &self,
        addr: SocketAddr,
        expected: PeerId,
        link: LinkSettings,
    ) -> Result<Session, DialError> {
        let mut config = quinn::ClientConfig::new(self.client_crypto.clone());
        config.transport_config(link.transport(self.settings.max_streams));
        let connecting = self
            .endpoint
            .connect_with(config, addr, tls::SERVER_NAME)
            .map_err(|e| DialError::Connect(e.to_string()))?;
        let conn = connecting
            .await
            .map_err(|e| DialError::Connect(e.to_string()))?;
        let limit = auth_timeout(self.settings.auth_timeout_min, link.initial_rtt);
        let result = tokio::time::timeout(limit, self.auth.initiate(&conn, expected))
            .await
            .unwrap_or(Err(AuthError::Timeout));
        match result {
            Ok(a) => Ok(Session::new(
                self.next_id.fetch_add(1, Ordering::Relaxed),
                conn,
                a.peer,
                true,
                link,
            )),
            Err(e) => {
                conn.close(VarInt::from_u32(close::REFUSED), b"");
                Err(DialError::Auth(e))
            }
        }
    }

    /// The next incoming connection attempt, not yet handshaken. `None`
    /// once the endpoint is closed. Admit each with [`Transport::admit`],
    /// in its own task, so a slow handshake holds up no one else.
    pub async fn incoming(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    fn is_blocked(&self, addr: SocketAddr) -> bool {
        lock(&self.abuse).is_blocked(addr, Instant::now())
    }

    /// Times the per-host refusal bound (`refusals_per_minute_per_host`)
    /// blocked a whole host since this endpoint started. Peers behind one
    /// NAT or relay share a host, so each such block shuts them all out.
    pub fn hosts_blocked(&self) -> u64 {
        lock(&self.abuse).hosts_blocked
    }

    fn record_refusal(&self, addr: SocketAddr) {
        lock(&self.abuse).record(addr, Instant::now(), &self.settings);
    }

    /// Handshakes and authenticates an incoming connection. A peer that
    /// fails authentication gets the generic refusal, after a random
    /// delay, and nothing else. Refusals are counted per socket address
    /// (IP and port) and, with a higher bound, per host: peers behind one
    /// NAT or relay host share an IP, so a low bound by IP alone would
    /// block the innocent, while a bound by port alone is stepped around
    /// by changing the source port. A close for a proven key's status
    /// (0x11 to 0x13) counts too, without the delay.
    pub async fn admit(&self, incoming: quinn::Incoming) -> Result<Session, AdmitError> {
        let addr = incoming.remote_address();
        if self.is_blocked(addr) {
            incoming.ignore();
            return Err(AdmitError::Blocked);
        }
        let conn = incoming
            .await
            .map_err(|e| AdmitError::Handshake(e.to_string()))?;
        let link = self.settings.server_link;
        let limit = auth_timeout(self.settings.auth_timeout_min, link.initial_rtt);
        let result = tokio::time::timeout(limit, self.auth.respond(&conn))
            .await
            .unwrap_or(Err(AuthError::Timeout));
        match result {
            Ok(a) => Ok(Session::new(
                self.next_id.fetch_add(1, Ordering::Relaxed),
                conn,
                a.peer,
                false,
                link,
            )),
            Err(AuthError::Status(code)) => {
                self.record_refusal(addr);
                conn.close(VarInt::from_u32(code), b"");
                Err(AdmitError::Auth(AuthError::Status(code)))
            }
            Err(e) => {
                self.record_refusal(addr);
                let (lo, hi) = self.settings.refusal_delay;
                let delay = lock(&self.rng).duration_between(lo, hi);
                tokio::time::sleep(delay).await;
                conn.close(VarInt::from_u32(close::REFUSED), b"");
                Err(AdmitError::Auth(e))
            }
        }
    }
}

/// Why a transport could not start.
#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    Tls(TlsError),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "endpoint: {e}"),
            Self::Tls(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<TlsError> for TransportError {
    fn from(e: TlsError) -> Self {
        Self::Tls(e)
    }
}

/// An authenticated session with one peer. Cheap to clone.
#[derive(Clone)]
pub struct Session {
    inner: Arc<SessionInner>,
}

struct SessionInner {
    id: u64,
    conn: Connection,
    peer: PeerId,
    initiated_by_us: bool,
    established: Instant,
    link: Mutex<LinkSettings>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.inner.id)
            .field("peer", &self.inner.peer)
            .field("initiated_by_us", &self.inner.initiated_by_us)
            .finish()
    }
}

impl Session {
    fn new(
        id: u64,
        conn: Connection,
        peer: PeerId,
        initiated_by_us: bool,
        link: LinkSettings,
    ) -> Self {
        Self {
            inner: Arc::new(SessionInner {
                id,
                conn,
                peer,
                initiated_by_us,
                established: Instant::now(),
                link: Mutex::new(link),
            }),
        }
    }

    /// Unique within this transport.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    pub fn peer(&self) -> PeerId {
        self.inner.peer
    }

    pub fn initiated_by_us(&self) -> bool {
        self.inner.initiated_by_us
    }

    pub fn established(&self) -> Instant {
        self.inner.established
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.inner.conn.remote_address()
    }

    /// The settings this side uses for framing and batching.
    pub fn link(&self) -> LinkSettings {
        *lock(&self.inner.link)
    }

    /// Reclassifies the session (design §14.1: every minute, from live
    /// measurements). QUIC transport parameters stay as negotiated.
    pub fn set_link(&self, link: LinkSettings) {
        *lock(&self.inner.link) = link;
    }

    pub fn rtt(&self) -> Duration {
        self.inner.conn.rtt()
    }

    /// Live measurements, for classification and PeerRecords.
    pub fn estimate(&self) -> LinkEstimate {
        let stats = self.inner.conn.stats();
        let rtt = self.inner.conn.rtt();
        let sent = stats.path.sent_packets;
        let loss = (sent >= 100).then(|| stats.path.lost_packets as f64 / sent as f64);
        let bw_kbps = (rtt > Duration::ZERO)
            .then(|| stats.path.cwnd.saturating_mul(8) / (rtt.as_millis().max(1) as u64));
        LinkEstimate {
            srtt: Some(rtt),
            bw_kbps,
            loss,
        }
    }

    /// True once the connection has closed for any reason.
    pub fn is_closed(&self) -> bool {
        self.inner.conn.close_reason().is_some()
    }

    /// Resolves when the connection closes.
    pub async fn closed(&self) -> ConnectionError {
        self.inner.conn.closed().await
    }

    pub fn close(&self, code: u32, reason: &[u8]) {
        self.inner.conn.close(VarInt::from_u32(code), reason);
    }

    /// Sends one request and returns the first response frame.
    pub async fn call(
        &self,
        req: &Request,
        prio: i32,
        timeout: Duration,
    ) -> Result<Response, CallError> {
        let mut first = None;
        self.call_frames(req, prio, timeout, timeout, |r| {
            first = Some(r);
            Ok(false)
        })
        .await?;
        first.ok_or(CallError::NoResponse)
    }

    /// Sends one request and feeds every response frame to `on_frame`
    /// until the responder finishes or `on_frame` returns `false`.
    /// `first_timeout` bounds the wait for the first frame (it includes
    /// sending the request); `idle_timeout` the wait between later frames,
    /// so a long transfer that keeps moving is never cut short.
    pub async fn call_frames<F>(
        &self,
        req: &Request,
        prio: i32,
        first_timeout: Duration,
        idle_timeout: Duration,
        mut on_frame: F,
    ) -> Result<(), CallError>
    where
        F: FnMut(Response) -> Result<bool, CallError>,
    {
        let opened = tokio::time::timeout(first_timeout, async {
            let (mut send, recv) = self.inner.conn.open_bi().await?;
            let _ = send.set_priority(prio);
            frame::write(&mut send, &req.to_value())
                .await
                .map_err(write_err)?;
            let _ = send.finish();
            Ok::<_, CallError>(recv)
        })
        .await
        .map_err(|_| CallError::Timeout)??;
        let mut recv = opened;
        let mut wait = first_timeout;
        loop {
            let next = tokio::time::timeout(wait, frame::read(&mut recv, ABSOLUTE_MAX_FRAME))
                .await
                .map_err(|_| CallError::Timeout)??;
            let Some(v) = next else {
                return Ok(());
            };
            if !on_frame(Response::from_value(v)?)? {
                let _ = recv.stop(VarInt::from_u32(0));
                return Ok(());
            }
            wait = idle_timeout;
        }
    }

    /// The next request stream the peer opens. Read it with
    /// [`RequestStream::read`] in its own task.
    pub async fn accept_stream(&self) -> Result<RequestStream, ConnectionError> {
        let (send, recv) = self.inner.conn.accept_bi().await?;
        Ok(RequestStream { send, recv })
    }
}

/// A request stream the peer opened, not yet read.
#[derive(Debug)]
pub struct RequestStream {
    send: SendStream,
    recv: RecvStream,
}

impl RequestStream {
    /// Reads the request frame.
    pub async fn read(mut self, timeout: Duration) -> Result<IncomingRequest, CallError> {
        let v = tokio::time::timeout(timeout, frame::read(&mut self.recv, ABSOLUTE_MAX_FRAME))
            .await
            .map_err(|_| CallError::Timeout)??
            .ok_or(CallError::NoResponse)?;
        let request = Request::from_value(v)?;
        Ok(IncomingRequest {
            request,
            send: self.send,
        })
    }
}

/// A request read from the peer, waiting for its response.
#[derive(Debug)]
pub struct IncomingRequest {
    pub request: Request,
    send: SendStream,
}

impl IncomingRequest {
    pub fn set_priority(&self, prio: i32) {
        let _ = self.send.set_priority(prio);
    }

    /// Writes one response frame and keeps the stream open.
    pub async fn send_frame(&mut self, resp: &Response) -> Result<(), CallError> {
        frame::write(&mut self.send, &resp.to_value())
            .await
            .map_err(write_err)
    }

    /// Writes the only response frame and finishes.
    pub async fn respond(mut self, resp: &Response) -> Result<(), CallError> {
        self.send_frame(resp).await?;
        self.finish();
        Ok(())
    }

    pub fn finish(mut self) {
        let _ = self.send.finish();
    }
}

/// Convenience: a response body map.
pub fn body<I: IntoIterator<Item = (u64, Value)>>(entries: I) -> Value {
    Value::map(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_sources_are_swept_from_the_refusal_tables() {
        let start = Instant::now();
        let mut abuse = Abuse::default();
        for port in 0..(ABUSE_SWEEP_AT as u16 + 10) {
            let addr = SocketAddr::from(([10, 0, 0, 1], port));
            abuse
                .refusals
                .entry(Source::Addr(addr))
                .or_default()
                .push_back(start);
        }
        abuse.blocked.insert(
            Source::Addr(SocketAddr::from(([10, 0, 0, 2], 1))),
            start + Duration::from_secs(1),
        );
        // Within the minute nothing is stale.
        abuse.sweep(start + Duration::from_secs(30));
        assert_eq!(abuse.refusals.len(), ABUSE_SWEEP_AT + 10);
        // A second later is too soon for another sweep.
        abuse.sweep(start + Duration::from_millis(30_500));
        assert_eq!(abuse.refusals.len(), ABUSE_SWEEP_AT + 10);
        // After the minute, every source and the expired block go.
        abuse.sweep(start + Duration::from_secs(62));
        assert!(abuse.refusals.is_empty());
        assert!(abuse.blocked.is_empty());
    }

    #[test]
    fn changing_the_source_port_does_not_escape_the_refusal_limit() {
        let settings = EndpointSettings::new(b"mm1".to_vec());
        let start = Instant::now();
        let mut abuse = Abuse::default();
        // A fresh source port for every attempt: no one address passes its
        // bound of 5, but the host passes its bound of 20.
        let per_host = settings.refusals_per_minute_per_host;
        for i in 0..=per_host {
            let addr = SocketAddr::from(([198, 51, 100, 7], 40_000 + i as u16));
            let now = start + Duration::from_millis(100 * i as u64);
            assert!(!abuse.is_blocked(addr, now), "attempt {i} still served");
            abuse.record(addr, now, &settings);
        }
        let later = start + Duration::from_secs(5);
        let new_port = SocketAddr::from(([198, 51, 100, 7], 50_000));
        assert!(abuse.is_blocked(new_port, later), "the host is blocked");
        assert_eq!(abuse.hosts_blocked, 1, "one host block counted");
        // Another host is not.
        let other = SocketAddr::from(([198, 51, 100, 8], 50_000));
        assert!(!abuse.is_blocked(other, later));
        // The block runs out.
        let after = start + settings.refusal_block + Duration::from_secs(10);
        assert!(!abuse.is_blocked(new_port, after));
    }

    #[test]
    fn one_address_is_still_blocked_after_five_refusals() {
        let settings = EndpointSettings::new(b"mm1".to_vec());
        let start = Instant::now();
        let mut abuse = Abuse::default();
        let addr = SocketAddr::from(([198, 51, 100, 9], 4000));
        for i in 0..=settings.refusals_per_minute {
            assert!(!abuse.is_blocked(addr, start));
            abuse.record(addr, start + Duration::from_secs(i as u64), &settings);
        }
        let now = start + Duration::from_secs(7);
        assert!(abuse.is_blocked(addr, now));
        // One address's block is not a host block.
        assert_eq!(abuse.hosts_blocked, 0);
        // A neighbour behind the same NAT, on another port, is still served.
        let neighbour = SocketAddr::from(([198, 51, 100, 9], 4001));
        assert!(!abuse.is_blocked(neighbour, now));
    }

    #[test]
    fn an_ipv6_host_is_its_slash_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::2".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(host_of(a), host_of(b));
        assert_ne!(host_of(a), host_of(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(host_of(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }
}
