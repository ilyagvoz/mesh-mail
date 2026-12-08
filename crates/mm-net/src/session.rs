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
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, ConnectionError, RecvStream, SendStream, StoppedError, VarInt};
use tokio::sync::mpsc;

use crate::PeerId;
use crate::auth::{AuthError, Authenticated, Authenticator, Responded, auth_timeout};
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
    /// A peer that closes with 0x18 (duplicate session) before it has
    /// authenticated gave the attempt up for another of its dial (see
    /// [`Transport::dial_with`]): no refusal, as an honest neighbour on a
    /// flapping link does that often. Such closes have bounds of their
    /// own, looser than those of refusals, so that no one can have this
    /// end start authentications for it without limit: more than this
    /// many a minute from one source address...
    pub given_up_per_minute: usize,
    /// ...or more than this many from one host block it for
    /// `refusal_block` too. The two are counted apart, so a source may
    /// have both its refusals and its given-up attempts in one minute
    /// before it is blocked. A dial keeps its own fresh attempts to half
    /// of [`Self::given_up_per_minute`] (see [`Transport::dial_with`]),
    /// so an honest dialler with these settings never reaches it.
    pub given_up_per_minute_per_host: usize,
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
            given_up_per_minute: 20,
            given_up_per_minute_per_host: 40,
        }
    }
}

/// Why a dial failed.
#[derive(Debug)]
pub enum DialError {
    Connect(String),
    Auth(AuthError),
    /// The dial reached its [`Redial::give_up`] time with no session.
    GaveUp,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect failed: {e}"),
            Self::Auth(e) => write!(f, "{e}"),
            Self::GaveUp => write!(f, "no session in the time allowed"),
        }
    }
}

impl std::error::Error for DialError {}

/// Why an incoming connection was not admitted.
#[derive(Debug)]
pub enum AdmitError {
    /// The source address is blocked after repeated refusals or attempts
    /// given up; ignored.
    Blocked,
    Handshake(String),
    /// The peer closed the connection with 0x18 before authenticating:
    /// its dial gave this attempt up for another. No refusal, but counted
    /// against bounds of its own.
    GivenUp,
    Auth(AuthError),
}

impl fmt::Display for AdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked => f.write_str("source address blocked after repeated refusals"),
            Self::Handshake(e) => write!(f, "QUIC handshake failed: {e}"),
            Self::GivenUp => f.write_str("the peer gave this attempt up for another"),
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
pub fn host_of(ip: IpAddr) -> IpAddr {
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
    /// Attempts the peer gave up before authenticating (see
    /// [`AdmitError::GivenUp`]): counted apart, against looser bounds.
    given_up: HashMap<Source, VecDeque<Instant>>,
    blocked: HashMap<Source, Instant>,
    last_prune: Option<Instant>,
    /// Times a whole host was blocked (its bound, not one address's).
    hosts_blocked: u64,
}

/// What [`Abuse::record`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strike {
    /// A refusal (design §8.3).
    Refusal,
    /// An attempt the peer closed with 0x18 before authenticating.
    GivenUp,
}

impl Strike {
    /// How many a minute `src` may have.
    fn bound(self, src: Source, settings: &EndpointSettings) -> usize {
        match (self, src) {
            (Self::Refusal, Source::Addr(_)) => settings.refusals_per_minute,
            (Self::Refusal, Source::Host(_)) => settings.refusals_per_minute_per_host,
            (Self::GivenUp, Source::Addr(_)) => settings.given_up_per_minute,
            (Self::GivenUp, Source::Host(_)) => settings.given_up_per_minute_per_host,
        }
    }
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

    /// Counts one `strike` against `addr` and its host, and blocks
    /// whichever is past its bound for the last minute.
    fn record(
        &mut self,
        strike: Strike,
        addr: SocketAddr,
        now: Instant,
        settings: &EndpointSettings,
    ) {
        for src in Self::sources(addr) {
            let bound = strike.bound(src, settings);
            let table = match strike {
                Strike::Refusal => &mut self.refusals,
                Strike::GivenUp => &mut self.given_up,
            };
            let times = table.entry(src).or_default();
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

    /// Keeps the tables small: sources with nothing counted in the last
    /// minute and blocks that have run out are dropped.
    fn sweep(&mut self, now: Instant) {
        if self.refusals.len() + self.given_up.len() + self.blocked.len() <= ABUSE_SWEEP_AT
            || self
                .last_prune
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.last_prune = Some(now);
        let minute = Duration::from_secs(60);
        for table in [&mut self.refusals, &mut self.given_up] {
            table.retain(|_, t| {
                t.back()
                    .is_some_and(|last| now.duration_since(*last) <= minute)
            });
            if table.len() > ABUSE_MAX_SOURCES {
                table.clear();
            }
        }
        self.blocked.retain(|_, until| *until > now);
    }
}

/// One QUIC endpoint with its authenticator.
pub struct Transport {
    endpoint: quinn::Endpoint,
    auth: Arc<dyn Authenticator>,
    settings: EndpointSettings,
    client_crypto: Arc<QuicClientConfig>,
    abuse: Mutex<Abuse>,
    /// When the fresh attempts of the last minute to each address
    /// started, for [`Transport::take_fresh`].
    fresh: Mutex<HashMap<SocketAddr, VecDeque<Instant>>>,
    /// What each host has been heard to send on connections it dialled
    /// here, for [`Transport::heard_inbound`].
    inbound: Mutex<HashMap<IpAddr, Inbound>>,
    rng: Mutex<Rng>,
    next_id: AtomicU64,
}

/// See [`Transport::heard_inbound`].
#[derive(Default)]
struct Inbound {
    /// QUIC handshakes finished, and the datagrams of authentications
    /// that have ended.
    heard: u64,
    /// Connections still authenticating, by key.
    authenticating: Vec<(u64, Connection)>,
    next_key: u64,
    last: Option<Instant>,
}

/// Hosts whose inbound connections are remembered at most, and for how
/// long after the last.
const INBOUND_KEPT: usize = 4096;
const INBOUND_FOR: Duration = Duration::from_secs(600);

/// An authentication of an inbound connection, counted in
/// [`Transport::heard_inbound`] until dropped.
struct Admitting<'a> {
    transport: &'a Transport,
    host: IpAddr,
    key: u64,
}

impl Drop for Admitting<'_> {
    fn drop(&mut self) {
        let mut inbound = lock(&self.transport.inbound);
        if let Some(i) = inbound.get_mut(&self.host)
            && let Some(at) = i.authenticating.iter().position(|(k, _)| *k == self.key)
        {
            let (_, conn) = i.authenticating.swap_remove(at);
            i.heard += conn.stats().udp_rx.datagrams;
        }
    }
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

/// Length of this endpoint's connection IDs: 4 bytes where QUIC's usual
/// are 8. Every packet carries its receiver's ID, so on a 9.6 kbit/s link
/// the bytes saved on each of a mail's hundred or so packets add up
/// (design §14.1).
const CID_LEN: usize = 4;

/// Connection IDs of [`CID_LEN`] bytes: three random ones, which tell 16
/// million live IDs apart, and a keyed check byte, so most stray packets
/// are dropped unread, as quinn's own hashed IDs are.
struct ShortCids {
    random: quinn_proto::RandomConnectionIdGenerator,
    key: [u8; 16],
}

impl ShortCids {
    fn new() -> Self {
        let mut key = [0; 16];
        let mut random = quinn_proto::RandomConnectionIdGenerator::new(key.len());
        key.copy_from_slice(&quinn_proto::ConnectionIdGenerator::generate_cid(
            &mut random,
        ));
        Self {
            random: quinn_proto::RandomConnectionIdGenerator::new(CID_LEN - 1),
            key,
        }
    }

    fn check(&self, nonce: &[u8]) -> u8 {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(self.key)
            .chain_update(nonce)
            .finalize()[0]
    }
}

impl quinn_proto::ConnectionIdGenerator for ShortCids {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let nonce = self.random.generate_cid();
        let mut id = [0; CID_LEN];
        id[..CID_LEN - 1].copy_from_slice(&nonce);
        id[CID_LEN - 1] = self.check(&nonce);
        quinn::ConnectionId::new(&id)
    }

    fn validate(&self, cid: &quinn::ConnectionId) -> Result<(), quinn_proto::InvalidCid> {
        match cid.split_last() {
            Some((check, nonce)) if cid.len() == CID_LEN && *check == self.check(nonce) => Ok(()),
            _ => Err(quinn_proto::InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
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
        let mut config = quinn::EndpointConfig::default();
        config.cid_generator(|| Box::new(ShortCids::new()));
        let endpoint =
            quinn::Endpoint::new(config, Some(server), socket, Arc::new(quinn::TokioRuntime))
                .map_err(TransportError::Io)?;
        let client_crypto = tls::client_crypto(&settings.alpn)?;
        Ok(Self {
            endpoint,
            auth,
            settings,
            client_crypto,
            abuse: Mutex::default(),
            fresh: Mutex::default(),
            inbound: Mutex::default(),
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

    /// Dials `addr`, expecting `expected` there, with `link`'s settings:
    /// one attempt, left to QUIC's own retransmissions.
    pub async fn dial(
        &self,
        addr: SocketAddr,
        expected: PeerId,
        link: LinkSettings,
    ) -> Result<Session, DialError> {
        self.dial_with(addr, expected, link, None).await
    }

    /// Dials like [`Transport::dial`], and with `redial` also starts
    /// fresh attempts while the dial makes no progress.
    ///
    /// A handshake whose packets were lost while a link was down waits
    /// for QUIC's probe timeout, three initial RTTs and then doubling: on
    /// a 3 s link 9 s, then 18 s more. While the peer has answered
    /// nothing, the dial sends a fresh attempt after half a handshake
    /// instead, and then less often (see [`Redial::interval`]), so once a
    /// link that was down briefly is back an attempt gets through within
    /// about one and a half handshakes.
    /// Progress is the peer answering an attempt or an attempt's QUIC
    /// handshake finishing; after it, the next step gets a little more
    /// than one handshake before a fresh attempt joins in (see
    /// [`Redial::patience`]). The handshake time is the one `redial`
    /// expects, then the one this dial measures; a dial that expects none
    /// starts fresh attempts only once it has measured one. The first
    /// attempt keeps going alongside the fresh ones, so a link slower
    /// than expected still connects as without `redial`.
    ///
    /// At most one attempt authenticates at a time, so the peer never
    /// registers two sessions of one dial in an order the dial did not
    /// choose. The first attempt whose QUIC handshake finishes
    /// authenticates; the others still in their handshake are closed
    /// with 0x18 (duplicate session), which the peer does not count as a
    /// refusal. Once the peer has confirmed that attempt's handshake it
    /// has our authentication or will get it, as QUIC resends what was
    /// lost: the dial then starts no fresh attempt and closes any that
    /// comes through, as cutting the authentication off could leave the
    /// peer a session this end drops. Before that confirmation a fresh
    /// attempt that comes through replaces it: the peer has not finished
    /// the handshake, and QUIC resends our part of it only after its
    /// probe timeout. An authentication that times out or whose
    /// connection is lost is stuck, not refused: it is closed with 0x18,
    /// and the dial goes on with any attempt still in flight, or else
    /// fails.
    ///
    /// The peer's own limit on the authentication (`auth_timeout`, design
    /// §8.3) starts only when its side of the handshake finishes, a trip
    /// over the link after ours, and its last frame takes another trip to
    /// get here. So this end waits `auth_timeout` and, on top, the round
    /// trip its handshake measured (at most `auth_timeout` more): with the
    /// bare `auth_timeout` it gave up on a slow link while the peer's
    /// answer, sent within the peer's limit, was still on its way, and
    /// the peer's session closed as given up. On a fast link the round
    /// trip adds nothing that matters.
    ///
    /// On a link whose bandwidth is the bottleneck every spare attempt
    /// delays the others, and the round trips a handshake measures do
    /// not show it. So no fresh attempt joins an authentication that has
    /// heard from the peer since the last fresh attempt was due: it is
    /// slow, not stuck, and on such a link a fresh attempt would only
    /// hold it up further. One that has heard nothing gets a fresh
    /// attempt as before. Where the caller knows the link's rate to be at
    /// least 32 kbit/s, an authentication heard but running past
    /// [`Redial::stuck_after`] counts as stuck too (design §8.7 (b)).
    /// While no authentication runs, the caller keeps attempts apart by
    /// [`Redial::min_wait`].
    ///
    /// While [`Redial::hold`] says so, as when the caller already holds a
    /// session with the peer, the dial starts no fresh attempt. Nor does
    /// it while the peer's host is heard dialling here (see
    /// [`Transport::heard_inbound`]): where both ends dial at once on a
    /// slow link, the peer's dial shows the link is up, and a spare
    /// attempt would only delay both sign-ins past their limit.
    ///
    /// The peer counts each attempt a dial gives up against a bound of
    /// its own (see [`EndpointSettings::given_up_per_minute`]), so dials
    /// to one address start at most half that many fresh attempts a
    /// minute, together.
    ///
    /// The dial gives up once the peer has not answered for
    /// [`Redial::give_up`], meant to be longer than an authentication
    /// takes, and an authentication under way has run to its own limit:
    /// it closes what it has in flight. After three times that in all it
    /// starts no more attempts but lets those in flight finish, as the
    /// peer may already have registered one still authenticating here.
    pub async fn dial_with(
        &self,
        addr: SocketAddr,
        expected: PeerId,
        link: LinkSettings,
        redial: Option<Redial>,
    ) -> Result<Session, DialError> {
        let mut config = quinn::ClientConfig::new(self.client_crypto.clone());
        config.transport_config(link.transport(self.settings.max_streams));
        let auth_limit = auth_timeout(self.settings.auth_timeout_min, link.initial_rtt);
        let (heard_tx, mut heard_rx) = mpsc::unbounded_channel();
        let attempt = || {
            let connecting = self
                .endpoint
                .connect_with(config.clone(), addr, tls::SERVER_NAME)
                .map_err(|e| DialError::Connect(e.to_string()))?;
            Ok::<_, DialError>(Attempt::new(connecting, heard_tx.clone()))
        };
        let mut dial = Attempts::default();
        dial.first = Some(attempt()?);
        let started = Instant::now();
        // How long a handshake takes on this link, as far as known.
        let mut handshake = redial.as_ref().and_then(|r| r.handshake);
        // Datagrams the authenticating attempt had had from the peer when
        // last looked at, and what the peer's own dials here had.
        let mut authing_heard = 0u64;
        let mut inbound_heard = self.heard_inbound(addr);
        // The last progress, and the fresh attempts started since.
        let mut progress: Option<Instant> = None;
        let mut silent = 0u32;
        // When the last progress or fresh attempt was.
        let mut last = started;
        let window = link.receive_window;
        let authenticate = |conn: Connection, took: Duration| {
            let auth = self.auth.clone();
            let c = conn.clone();
            // The peer's limit starts a trip later, and its answer takes
            // a trip back (see above).
            let until = Instant::now() + auth_limit + conn.rtt().min(auth_limit);
            Authing {
                conn,
                took,
                began: Instant::now()
                    .checked_sub(took)
                    .unwrap_or_else(Instant::now),
                until,
                fut: Box::pin(async move {
                    let signing_in =
                        tokio::time::timeout_at(until.into(), auth.initiate(&c, expected));
                    let nudge = nudge_once_confirmed(&c, window);
                    tokio::pin!(signing_in, nudge);
                    let mut nudging = true;
                    loop {
                        tokio::select! {
                            r = &mut signing_in => break r.unwrap_or(Err(AuthError::Timeout)),
                            () = &mut nudge, if nudging => nudging = false,
                        }
                    }
                }),
            }
        };
        let mut timers = redial.as_ref().map(|r| Timers {
            restart: Box::pin(tokio::time::sleep(r.max_wait)),
            give_up: Box::pin(tokio::time::sleep(r.give_up)),
        });
        loop {
            if let (Some(r), Some(t)) = (&redial, &mut timers) {
                let wait = match (handshake, progress) {
                    // Nothing to time attempts by, or an authentication
                    // that QUIC will see through.
                    (None, _) => Duration::from_secs(86_400),
                    _ if dial.authing.as_ref().is_some_and(Authing::confirmed) => {
                        Duration::from_secs(86_400)
                    }
                    (Some(h), Some(_)) if silent == 0 => r.patience(h),
                    (Some(h), _) => r.interval(h, silent),
                };
                t.restart.as_mut().reset((last + wait).into());
                let mut at = (progress.unwrap_or(started) + r.give_up).min(started + r.give_up * 3);
                // An authentication runs to its own limit, past the
                // peer's: giving up sooner could drop an answer the peer
                // sent within its limit (see above).
                if let Some(a) = &dial.authing {
                    at = at.max(a.until);
                }
                t.give_up.as_mut().reset(at.into());
            }
            let event =
                std::future::poll_fn(|cx| dial.poll_event(cx, &mut heard_rx, timers.as_mut()))
                    .await;
            match event {
                Event::Heard => {
                    tracing::debug!(%addr, "dial: peer answered");
                    silent = 0;
                    last = Instant::now();
                    progress = Some(last);
                }
                Event::GiveUp => {
                    tracing::debug!(%addr, authing = dial.authing.is_some(), "dial: giving up");
                    let silent_for = progress.unwrap_or(started).elapsed();
                    if redial.as_ref().is_some_and(|r| silent_for >= r.give_up) || dial.is_empty() {
                        // Dropping `dial` closes what is in flight.
                        return Err(DialError::GaveUp);
                    }
                    // The peer still answers: let what is in flight finish.
                    timers = None;
                }
                Event::Restart if dial.authing.as_ref().is_some_and(Authing::confirmed) => {}
                // The authentication still hears the peer: slow, not
                // stuck. Wait as long again.
                Event::Restart
                    if let Some(heard) = dial.authing.as_ref().map(Authing::heard)
                        && heard > authing_heard
                        && !dial.authing.as_ref().is_some_and(|a| {
                            redial
                                .as_ref()
                                .and_then(|r| r.stuck_after)
                                .is_some_and(|limit| a.began.elapsed() >= limit)
                        }) =>
                {
                    tracing::debug!(%addr, "dial: authentication still hears the peer");
                    authing_heard = heard;
                    last = Instant::now();
                }
                Event::Restart
                    if redial
                        .as_ref()
                        .and_then(|r| r.hold.as_ref())
                        .is_some_and(Hold::held) =>
                {
                    tracing::debug!(%addr, "dial: held, no fresh attempt");
                    last = Instant::now();
                }
                Event::Restart => {
                    last = Instant::now();
                    let inbound = self.heard_inbound(addr);
                    if inbound > inbound_heard {
                        // The peer's own dial is heard: the link is up.
                        inbound_heard = inbound;
                        tracing::debug!(%addr, "dial: the peer's own dial is heard, no fresh attempt");
                        continue;
                    }
                    if !self.take_fresh(addr) {
                        tracing::debug!(%addr, "dial: no fresh attempt left this minute");
                        continue;
                    }
                    tracing::debug!(%addr, silent, "dial: fresh attempt");
                    if dial.fresh.len() == FRESH_KEPT
                        && let Some(old) = dial.fresh.pop_front()
                    {
                        old.abandon();
                    }
                    dial.fresh.push_back(attempt()?);
                    silent = silent.saturating_add(1);
                }
                Event::Connected(Ok((conn, took))) => {
                    let confirmed = dial.authing.as_ref().is_some_and(Authing::confirmed);
                    tracing::debug!(%addr, ?took, authing = dial.authing.is_some(), confirmed, "dial: handshake done");
                    // This attempt has just come through: the others are
                    // slower or stuck.
                    dial.abandon_connecting();
                    silent = 0;
                    last = Instant::now();
                    progress = Some(last);
                    handshake = Some(took);
                    if confirmed {
                        conn.close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
                    } else {
                        if let Some(old) = dial.authing.take() {
                            old.conn
                                .close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
                        }
                        dial.authing = Some(authenticate(conn, took));
                        authing_heard = dial.authing.as_ref().map_or(0, Authing::heard);
                    }
                }
                Event::Connected(Err(e)) => {
                    tracing::debug!(%addr, "dial: attempt failed: {e}");
                    if dial.is_empty() {
                        return Err(DialError::Connect(e.to_string()));
                    }
                }
                Event::Authed(Ok(a), conn, took) => {
                    dial.abandon_connecting();
                    // The peer sent its last authentication frame before
                    // this side's could check: it has finished its side.
                    return Ok(Session::new(
                        self.next_id.fetch_add(1, Ordering::Relaxed),
                        conn,
                        a.into(),
                        true,
                        link,
                        took,
                    ));
                }
                Event::Authed(Err(e), conn, _) if auth_stuck(&e, &conn) => {
                    tracing::debug!(%addr, "dial: authentication stuck: {e}");
                    // Not refused: the peer counts it as given up only.
                    conn.close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
                    if dial.is_empty() {
                        return Err(DialError::Auth(e));
                    }
                }
                Event::Authed(Err(e), conn, _) => {
                    conn.close(VarInt::from_u32(close::REFUSED), b"");
                    return Err(DialError::Auth(e));
                }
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

    /// Times a per-host bound (`refusals_per_minute_per_host`, or
    /// `given_up_per_minute_per_host`) blocked a whole host since this
    /// endpoint started. Peers behind one NAT or relay share a host, so
    /// each such block shuts them all out.
    pub fn hosts_blocked(&self) -> u64 {
        lock(&self.abuse).hosts_blocked
    }

    /// How much the host of `addr` has been heard to send on connections
    /// it dialled here: one for each QUIC handshake finished, and the
    /// datagrams of each authentication. It only grows, while kept (see
    /// [`INBOUND_FOR`]). A dial to `addr` that sees it grow knows the link
    /// to the peer's host carries round trips and the peer dials here
    /// itself: on a slow link where both ends dial at once, a fresh
    /// attempt would only delay both. A handshake begun counts for
    /// nothing, as on a flapping link an Initial gets through now and
    /// then, and there fresh attempts are what bring the link back. By
    /// host, not address, as the peer's
    /// dials may come from another port (behind a NAT, or a relay); where
    /// several nodes share a host, a dial to one of them holds back for
    /// the others' too, as without fresh attempts.
    fn heard_inbound(&self, addr: SocketAddr) -> u64 {
        lock(&self.inbound).get(&host_of(addr.ip())).map_or(0, |i| {
            i.heard
                + i.authenticating
                    .iter()
                    .map(|(_, c)| c.stats().udp_rx.datagrams)
                    .sum::<u64>()
        })
    }

    /// Notes that the host of `addr` finished the QUIC handshake of
    /// `conn`, a connection it dialled, whose authentication is then
    /// counted until the returned guard drops.
    fn note_inbound(&self, addr: SocketAddr, conn: &Connection) -> Option<Admitting<'_>> {
        let now = Instant::now();
        let host = host_of(addr.ip());
        let mut inbound = lock(&self.inbound);
        if !inbound.contains_key(&host) {
            inbound.retain(|_, i| {
                !i.authenticating.is_empty()
                    || i.last.is_some_and(|t| now.duration_since(t) < INBOUND_FOR)
            });
            if inbound.len() >= INBOUND_KEPT {
                return None;
            }
        }
        let i = inbound.entry(host).or_default();
        i.heard += 1;
        i.last = Some(now);
        let key = i.next_key;
        i.next_key += 1;
        i.authenticating.push((key, conn.clone()));
        Some(Admitting {
            transport: self,
            host,
            key,
        })
    }

    /// Takes one of the fresh attempts that dials to `addr` may start in
    /// a minute: half of [`EndpointSettings::given_up_per_minute`], as
    /// the peer counts every attempt a dial gives up against its own,
    /// and every fresh attempt may end so. False once they are used up.
    fn take_fresh(&self, addr: SocketAddr) -> bool {
        let now = Instant::now();
        let minute = Duration::from_secs(60);
        let mut fresh = lock(&self.fresh);
        fresh.retain(|_, started| {
            while started
                .front()
                .is_some_and(|t| now.duration_since(*t) >= minute)
            {
                started.pop_front();
            }
            !started.is_empty()
        });
        let started = fresh.entry(addr).or_default();
        if started.len() >= (self.settings.given_up_per_minute / 2).max(1) {
            return false;
        }
        started.push_back(now);
        true
    }

    fn record(&self, strike: Strike, addr: SocketAddr) {
        lock(&self.abuse).record(strike, addr, Instant::now(), &self.settings);
    }

    /// Handshakes and authenticates an incoming connection. A peer that
    /// fails authentication gets the generic refusal, after a random
    /// delay, and nothing else. Refusals are counted per socket address
    /// (IP and port) and, with a higher bound, per host: peers behind one
    /// NAT or relay host share an IP, so a low bound by IP alone would
    /// block the innocent, while a bound by port alone is stepped around
    /// by changing the source port. A close for a proven key's status
    /// (0x11 to 0x13) counts too, without the delay. A peer that closes
    /// with 0x18 before authenticating is not refused, but counted against
    /// bounds of its own (see [`EndpointSettings::given_up_per_minute`]):
    /// also one that sent nothing of its sign-in and whose 0x18 comes
    /// within the refusal's delay and a round trip after the
    /// authentication timed out here, as a dialler waits that much longer
    /// (see [`Transport::dial_with`]). The streams a timed-out
    /// authentication accepted stay open until the refusal's close.
    pub async fn admit(&self, incoming: quinn::Incoming) -> Result<Session, AdmitError> {
        let addr = incoming.remote_address();
        if self.is_blocked(addr) {
            incoming.ignore();
            return Err(AdmitError::Blocked);
        }
        let started = Instant::now();
        let conn = incoming
            .await
            .map_err(|e| AdmitError::Handshake(e.to_string()))?;
        let took = started.elapsed();
        let admitting = self.note_inbound(addr, &conn);
        diallers_ids_in(&conn).await;
        let link = self.settings.server_link;
        let limit = auth_timeout(self.settings.auth_timeout_min, link.initial_rtt);
        // Kept until the connection is closed: dropping it on a timeout
        // would end the streams it accepted before the refusal's close.
        let mut responding = self.auth.respond(&conn);
        let result = tokio::time::timeout(limit, &mut responding)
            .await
            .unwrap_or(Err(AuthError::Timeout));
        drop(admitting);
        match result {
            Ok(responded) => {
                drop(responding);
                Ok(Session::new(
                    self.next_id.fetch_add(1, Ordering::Relaxed),
                    conn,
                    responded,
                    false,
                    link,
                    took,
                ))
            }
            // Not a refusal: the peer's dial gave this attempt up (an
            // honest node on a flapping link does that often). Still
            // counted, against looser bounds, as anyone can close so.
            Err(e) if gave_up_unchecked(&e, given_up_by_peer(&conn)) => {
                self.record(Strike::GivenUp, addr);
                Err(AdmitError::GivenUp)
            }
            Err(AuthError::Status(code)) => {
                self.record(Strike::Refusal, addr);
                conn.close(VarInt::from_u32(code), b"");
                Err(AdmitError::Auth(AuthError::Status(code)))
            }
            Err(e) => {
                let (lo, hi) = self.settings.refusal_delay;
                let delay = lock(&self.rng).duration_between(lo, hi);
                let silent = || conn.stats().frame_rx.stream == 0;
                if matches!(e, AuthError::Timeout) && silent() {
                    // Nothing of a sign-in came. A dialler waits a round
                    // trip past this limit (see [`Transport::dial_with`]),
                    // and one whose sign-in is stuck then closes with
                    // 0x18: that close is still on its way when this
                    // limit runs out. Wait for it as well as the
                    // refusal's delay, so that it counts as given up, as
                    // it would have before the limit. The round trip is
                    // taken at its longest, the handshake's included, as
                    // the dialler measured its own before this end's
                    // settled.
                    let trip = conn.rtt().max(took).min(limit);
                    let _ = tokio::time::timeout(delay + trip, conn.closed()).await;
                    // Still nothing of a sign-in? One begun during this
                    // wait timed out part sent, a refusal as before: its
                    // 0x18 does not make it given up.
                    if given_up_by_peer(&conn) && silent() {
                        self.record(Strike::GivenUp, addr);
                        return Err(AdmitError::GivenUp);
                    }
                    self.record(Strike::Refusal, addr);
                } else {
                    self.record(Strike::Refusal, addr);
                    tokio::time::sleep(delay).await;
                }
                conn.close(VarInt::from_u32(close::REFUSED), b"");
                drop(responding);
                Err(AdmitError::Auth(e))
            }
        }
    }
}

/// How [`Transport::dial_with`] starts fresh attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redial {
    /// How long a QUIC handshake is expected to take on this link, if
    /// known: the last one measured, by either end (see
    /// [`Session::handshake_time`]). Without it the dial starts fresh
    /// attempts only once it has measured a handshake itself.
    pub handshake: Option<Duration>,
    /// The shortest wait between fresh attempts.
    pub min_wait: Duration,
    /// The longest wait between fresh attempts. While the peer stays
    /// silent the wait doubles after every fresh attempt, up to this, so
    /// a peer that is gone for long gets few packets.
    pub max_wait: Duration,
    /// The dial gives up once the peer has not answered for this long, or
    /// has taken three times this in all; an authentication under way
    /// runs to its own limit first.
    pub give_up: Duration,
    /// While this says so, the dial starts no fresh attempt and lets those
    /// in flight go on: for instance while its owner already holds a
    /// session with the peer, the peer's own dial having come through
    /// first. Two crossed sessions are for the owner to settle, and on a
    /// slow link every spare attempt delays that.
    pub hold: Option<Hold>,
    /// Where the link's rate is known and at least 32 kbit/s (design
    /// §8.7 (b), row 44): an authentication that still hears the peer is
    /// slow, not stuck, only while its attempt has run less than this,
    /// its handshake included. Past it, it is stuck, heard or not, and a
    /// fresh attempt may join it under the other rules. `None`: one that
    /// hears the peer is never joined.
    pub stuck_after: Option<Duration>,
}

/// Whether a dial's fresh attempts are held (see [`Redial::hold`]): asked
/// each time one is due.
#[derive(Clone)]
pub struct Hold(Arc<dyn Fn() -> bool + Send + Sync>);

impl Hold {
    pub fn new(held: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(held))
    }

    pub fn held(&self) -> bool {
        (self.0)()
    }
}

impl std::fmt::Debug for Hold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hold")
    }
}

impl PartialEq for Hold {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Hold {}

impl Redial {
    /// While the peer has answered nothing, the wait before the next
    /// fresh attempt, after `silent` fresh attempts: half a `handshake`,
    /// doubling after each. The first is below a round trip, so a link
    /// that comes back soon gets an attempt soon; on a sound link that
    /// costs one spare handshake. The doubling keeps a link of unknown
    /// bandwidth that is out for longer from filling with attempts that
    /// all arrive once it is back.
    pub fn interval(&self, handshake: Duration, silent: u32) -> Duration {
        let factor = 1u32 << silent.min(16);
        (handshake / 2)
            .max(self.min_wait)
            .saturating_mul(factor)
            .min(self.max_wait.max(self.min_wait))
    }

    /// After progress, how long the next step (the rest of the
    /// handshake, or authentication) may take before a fresh attempt
    /// joins in: an eighth more than a `handshake`.
    pub fn patience(&self, handshake: Duration) -> Duration {
        (handshake + handshake / 8).max(self.min_wait)
    }
}

/// The longest an accepted connection waits for the dialler's connection
/// IDs before it authenticates (see [`diallers_ids_in`]): an eighth of its
/// round trip, within these bounds.
const IDS_WAIT_MIN: Duration = Duration::from_millis(25);
const IDS_WAIT_MAX: Duration = Duration::from_millis(250);

/// Waits until the dialler's NEW_CONNECTION_ID frames have arrived on
/// `conn`, an accepted connection whose handshake has finished, or for at
/// most an eighth of its round trip (see [`IDS_WAIT_MIN`]).
///
/// QUIC switches an accepted connection to the dialler's next connection
/// ID as soon as those frames arrive, and retires the first one. The
/// dialler stops routing a retired ID the moment the retirement arrives,
/// so a packet still in flight with the old ID that arrives after it, as
/// when the link reorders packets a few milliseconds apart, is dropped
/// and resent only after loss detection, a round trip or more later. The
/// dialler sends its IDs and its authentication at about the same time,
/// so without this wait the authentication's answer could be the packet
/// lost so: the peer had registered the session, and closed any other it
/// held, while the dialler was left with none for a round trip or two
/// (seen at 3.5 to 8 s on a 3 s link). Answering after the switch puts
/// the answer on an ID that the dialler keeps. If the wait runs out, as
/// when the IDs' packet was lost, the switch comes only once the dialler
/// resends them, a probe timeout later, long after the answer went out
/// on the old ID: no reordering of a few milliseconds puts the
/// retirement ahead of it then. A dialler without IDs to give (zero-
/// length ones) costs the full wait; this crate's endpoints always give
/// them.
async fn diallers_ids_in(conn: &Connection) {
    let limit = (conn.rtt() / 8).clamp(IDS_WAIT_MIN, IDS_WAIT_MAX);
    let started = Instant::now();
    let mut step = Duration::from_millis(1);
    while conn.stats().frame_rx.new_connection_id == 0
        && conn.close_reason().is_none()
        && started.elapsed() < limit
    {
        tokio::time::sleep(step.min(limit.saturating_sub(started.elapsed()))).await;
        step = (step * 2).min(Duration::from_millis(8));
    }
}

/// The longest wait between two looks at whether the peer has confirmed
/// the handshake of a dial (see [`nudge_once_confirmed`]), and the
/// shortest: a peer that never confirms costs the dial at most one look
/// each 5 ms until its sign-in limit, even on a LAN.
const CONFIRM_LOOK_MAX: Duration = Duration::from_millis(20);
const CONFIRM_LOOK_MIN: Duration = Duration::from_millis(5);

/// For a dialler signing in on `conn`, whose receive window is `window`:
/// once the peer has confirmed the handshake, sends it one small frame
/// that it must acknowledge (MAX_DATA, by widening the window a byte and
/// back), so that what this side sent before and the peer never got is
/// resent within a round trip, not a probe timeout or more later.
///
/// The dialler's Finished leaves in one datagram with its first 1-RTT
/// packets: its connection IDs and the AuthInit. Where that datagram is
/// lost, the dialler resends the Finished on its handshake probe timer,
/// but the peer, still in its handshake, had thrown away any 1-RTT packet
/// that reached it before (quinn does not buffer them), and once it
/// confirms, the dialler has nothing more in flight that the peer must
/// acknowledge. Its own ACKs elicit nothing, so the AuthInit stays
/// unacknowledged until the dialler's application-data probe timer fires,
/// which, with the backoff the lost handshake cost, came about 11 s in on
/// a 1.2 s link: past the dialler's sign-in limit. The peer's
/// acknowledgement of this frame lets loss detection see the AuthInit
/// lost at once (RFC 9002 §6.1.2: sent over 9/8 of a round trip before a
/// packet acknowledged) and resend it. Where nothing was lost the frame
/// costs one small packet and the peer's ACK, which it mostly sends with
/// its answer anyway.
///
/// quinn 0.11 offers no PING to an application; a larger connection-level
/// receive window is the one change it announces at once. The window is
/// set back right away, and stays as configured. Ends when the frame is
/// sent, or when the connection closes first.
async fn nudge_once_confirmed(conn: &Connection, window: u64) {
    let mut step = CONFIRM_LOOK_MIN;
    while conn.stats().frame_rx.handshake_done == 0 {
        if conn.close_reason().is_some() {
            return;
        }
        tokio::time::sleep(step).await;
        let limit = (conn.rtt() / 32).clamp(CONFIRM_LOOK_MIN, CONFIRM_LOOK_MAX);
        step = (step * 2).min(limit);
    }
    let Ok(wider) = VarInt::from_u64(window.saturating_add(1)) else {
        return;
    };
    conn.set_receive_window(wider);
    if let Ok(window) = VarInt::from_u64(window) {
        conn.set_receive_window(window);
    }
}

/// Whether an authentication that failed with `e` on `conn` is stuck
/// rather than refused: it timed out, or its connection was lost, not
/// closed by the peer.
fn auth_stuck(e: &AuthError, conn: &Connection) -> bool {
    match e {
        AuthError::Timeout => true,
        AuthError::Connection(_) => matches!(
            conn.close_reason(),
            Some(ConnectionError::TimedOut | ConnectionError::Reset)
        ),
        AuthError::Refused(_) | AuthError::Status(_) => false,
    }
}

type Handshake =
    Pin<Box<dyn Future<Output = Result<(Connection, Duration), ConnectionError>> + Send>>;

/// One connection attempt of a dial, still in its QUIC handshake. It
/// yields the connection and how long the handshake took.
struct Attempt {
    fut: Handshake,
}

impl Attempt {
    fn new(mut connecting: quinn::Connecting, heard: mpsc::UnboundedSender<()>) -> Self {
        let started = Instant::now();
        Self {
            fut: Box::pin(async move {
                // The peer's first answer: this attempt is not lost.
                let answered = connecting.handshake_data().await.is_ok().then(|| {
                    let _ = heard.send(());
                    Instant::now()
                });
                let conn = connecting.await?;
                // What the handshake takes on this link: a round trip and
                // the rest of the peer's answer, without the time its
                // first packets waited to be resent.
                let took = match answered {
                    Some(at) => started.elapsed().min(conn.rtt() + at.elapsed()),
                    None => started.elapsed(),
                };
                Ok((conn, took))
            }),
        }
    }

    /// Gives the attempt up. One whose handshake has just finished,
    /// unseen, is closed with 0x18, which the peer does not count as a
    /// refusal; any other closes as it is dropped, before the peer could
    /// have finished its side.
    fn abandon(mut self) {
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready(Ok((conn, _))) = self.fut.as_mut().poll(&mut cx) {
            conn.close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
        }
    }
}

/// The attempt of a dial that is authenticating: there is at most one.
struct Authing {
    conn: Connection,
    took: Duration,
    /// When its attempt started: its handshake began `took` before the
    /// authentication.
    began: Instant,
    /// When the authentication times out.
    until: Instant,
    fut: Pin<Box<dyn Future<Output = Result<Authenticated, AuthError>> + Send>>,
}

impl Authing {
    /// Whether the peer has confirmed the QUIC handshake (its
    /// HANDSHAKE_DONE has arrived): it has finished its side.
    fn confirmed(&self) -> bool {
        self.conn.stats().frame_rx.handshake_done > 0
    }

    /// How many datagrams the attempt has had from the peer so far.
    fn heard(&self) -> u64 {
        self.conn.stats().udp_rx.datagrams
    }
}

/// Fresh attempts a dial keeps in flight: started half a handshake
/// apart at first, the oldest is at least a handshake and a half old when
/// the next one replaces it, time enough to come through on a link that
/// was back when it started.
const FRESH_KEPT: usize = 3;

/// The attempts of one dial in flight. Dropping it gives them all up.
#[derive(Default)]
struct Attempts {
    /// The dial's first attempt, kept to the end: on a link slower than
    /// expected it is the one that gets through.
    first: Option<Attempt>,
    /// The latest fresh attempts, oldest first.
    fresh: VecDeque<Attempt>,
    authing: Option<Authing>,
}

/// The timers of a dial with [`Redial`].
struct Timers {
    /// When to start a fresh attempt.
    restart: Pin<Box<tokio::time::Sleep>>,
    /// When to give up.
    give_up: Pin<Box<tokio::time::Sleep>>,
}

enum Event {
    /// The peer answered an attempt.
    Heard,
    /// Time for a fresh attempt.
    Restart,
    /// Time to give up.
    GiveUp,
    /// An attempt finished or failed its QUIC handshake.
    Connected(Result<(Connection, Duration), ConnectionError>),
    /// Authentication finished or failed.
    Authed(Result<Authenticated, AuthError>, Connection, Duration),
}

impl Attempts {
    fn is_empty(&self) -> bool {
        self.first.is_none() && self.fresh.is_empty() && self.authing.is_none()
    }

    fn abandon_connecting(&mut self) {
        for a in self.first.take().into_iter().chain(self.fresh.drain(..)) {
            a.abandon();
        }
    }

    fn poll_event(
        &mut self,
        cx: &mut Context<'_>,
        heard: &mut mpsc::UnboundedReceiver<()>,
        timers: Option<&mut Timers>,
    ) -> Poll<Event> {
        if let Some(a) = &mut self.authing
            && let Poll::Ready(r) = a.fut.as_mut().poll(cx)
        {
            let a = self.authing.take().expect("just polled");
            return Poll::Ready(Event::Authed(r, a.conn, a.took));
        }
        if let Some(a) = &mut self.first
            && let Poll::Ready(r) = a.fut.as_mut().poll(cx)
        {
            self.first = None;
            return Poll::Ready(Event::Connected(r));
        }
        for i in 0..self.fresh.len() {
            if let Poll::Ready(r) = self.fresh[i].fut.as_mut().poll(cx) {
                self.fresh.remove(i);
                return Poll::Ready(Event::Connected(r));
            }
        }
        if heard.poll_recv(cx).is_ready() {
            return Poll::Ready(Event::Heard);
        }
        if let Some(t) = timers {
            if t.give_up.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::GiveUp);
            }
            if t.restart.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Event::Restart);
            }
        }
        Poll::Pending
    }
}

impl Drop for Attempts {
    fn drop(&mut self) {
        self.abandon_connecting();
        if let Some(a) = self.authing.take() {
            a.conn
                .close(VarInt::from_u32(close::DUPLICATE_SESSION), b"");
        }
    }
}

/// Whether the peer closed `conn` with 0x18 (duplicate session): an
/// attempt that its dial gave up for another (see [`Transport::dial_with`]).
/// Whether an authentication that failed with `e` was given up by the
/// dialler before its proof was checked: it closed the connection with
/// 0x18 (`closed_as_duplicate`) and the authentication failed for the
/// lost connection. A proof checked and refused, or a status that
/// forbids service, is a refusal however the dialler closes.
fn gave_up_unchecked(e: &AuthError, closed_as_duplicate: bool) -> bool {
    closed_as_duplicate && matches!(e, AuthError::Connection(_))
}

fn given_up_by_peer(conn: &Connection) -> bool {
    matches!(
        conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(c))
            if c.error_code == VarInt::from_u32(close::DUPLICATE_SESSION)
    )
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
    handshake: Duration,
    handshake_lost: bool,
    link: Mutex<LinkSettings>,
    /// The keep-alive interval QUIC uses on this connection: the one in
    /// force when it was made, which reclassifying does not change.
    keep_alive: Duration,
    confirmed: Confirmed,
    /// The rate the peer stated in its Hello (key 2 `bw_kbps`, §8.4).
    stated_kbps: Option<u64>,
    /// The Hello the peer sent in this session's own handshake (§8.4).
    peer_hello: Option<Vec<u8>>,
    timing: Timing,
    /// Requests this side has sent, for [`Session::requests`].
    requests: AtomicU64,
}

/// The stopped future of a finished send stream (see
/// [`SendStream::stopped`]).
type Stopped = Pin<Box<dyn Future<Output = Result<Option<VarInt>, StoppedError>> + Send + Sync>>;

/// Whether the peer is known to have finished signing in on a session,
/// for [`Session::peer_confirmed`].
struct Confirmed {
    yes: AtomicBool,
    /// While unknown: the stream of this side's last authentication frame,
    /// and its stopped future. `None` once known, either way.
    watch: Mutex<Option<(SendStream, Stopped)>>,
}

impl Confirmed {
    fn new(last: Option<SendStream>) -> Self {
        Self {
            yes: AtomicBool::new(last.is_none()),
            watch: Mutex::new(last.map(|s| {
                let stopped: Stopped = Box::pin(s.stopped());
                (s, stopped)
            })),
        }
    }

    fn get(&self) -> bool {
        if self.yes.load(Ordering::Acquire) {
            return true;
        }
        let mut watch = lock(&self.watch);
        let Some((_, stopped)) = watch.as_mut() else {
            return false;
        };
        // Polled only when asked: nothing waits on it in between. A noop
        // waker is enough, as each look polls it again.
        match stopped
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Pending => false,
            // Finished, and every byte acknowledged.
            Poll::Ready(Ok(None)) => {
                self.yes.store(true, Ordering::Release);
                *watch = None;
                true
            }
            // The peer stopped the stream before acknowledging all of it.
            // An initiator of this build reads its stream to the end
            // (`auth::read_to_fin`); an older one drops it after the frame,
            // and its STOP_SENDING can overtake the acknowledgement. Not
            // known yet, then: watch on with a fresh stopped future, which
            // gives `Ok(None)` once the rest is acknowledged and the stream
            // freed. This side never resets the stream while it watches.
            Poll::Ready(Ok(Some(_))) => {
                if let Some((send, stopped)) = watch.as_mut() {
                    *stopped = Box::pin(send.stopped());
                }
                false
            }
            // The connection is gone: never confirmed.
            Poll::Ready(Err(_)) => {
                *watch = None;
                false
            }
        }
    }
}

/// Called after each sample a session's timed answers give (see
/// [`Session::time_answers`]).
pub type RateSink = Arc<dyn Fn(&Session) + Send + Sync>;

/// The timing of a session's answers (design §14.6): off until its owner
/// turns it on.
struct Timing {
    sink: Mutex<Option<RateSink>>,
    /// One flight is timed at a time: two at once share the link, and
    /// each would read the other's datagrams as its own.
    slot: Arc<tokio::sync::Semaphore>,
    samples: Mutex<Vec<f64>>,
}

/// Samples kept per session: enough for a steady median.
const MAX_SAMPLES: usize = 16;

/// How often a timed flight looks at the connection's counts between
/// arrivals, so an acknowledgement or keep-alive that arrives between
/// two of the answer's datagrams is seen at a look of its own.
const LOOK_TICK: Duration = Duration::from_millis(2);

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
    /// A session on `conn`, signed in as `auth` says: who the peer is,
    /// the stream of this side's last authentication frame, if any, and
    /// the rate the peer stated.
    fn new(
        id: u64,
        conn: Connection,
        auth: Responded,
        initiated_by_us: bool,
        link: LinkSettings,
        handshake: Duration,
    ) -> Self {
        let Responded {
            peer,
            last,
            stated_kbps,
            peer_hello,
        } = auth;
        // Only now are the handshake's lost packets known for lost: a
        // later packet had to be acknowledged.
        let handshake_lost = conn.stats().path.lost_packets > 0;
        Self {
            inner: Arc::new(SessionInner {
                id,
                conn,
                peer,
                initiated_by_us,
                established: Instant::now(),
                handshake,
                handshake_lost,
                keep_alive: link.keep_alive,
                link: Mutex::new(link),
                confirmed: Confirmed::new(last),
                stated_kbps,
                peer_hello,
                timing: Timing {
                    sink: Mutex::new(None),
                    slot: Arc::new(tokio::sync::Semaphore::new(1)),
                    samples: Mutex::new(Vec::new()),
                },
                requests: AtomicU64::new(0),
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

    /// How long the QUIC handshake took: for a session this side
    /// dialled, that of the attempt that came through, from its first
    /// packet; for one the peer dialled, from the peer's first packet
    /// arriving to its last handshake packet. Either is about one round
    /// trip plus the time to send the handshake on this link.
    pub fn handshake_time(&self) -> Duration {
        self.inner.handshake
    }

    /// Whether this side had lost packets by the time the session was
    /// authenticated: then [`Self::handshake_time`] may hold the wait for
    /// their resending, not only the link's delay.
    pub fn handshake_lost(&self) -> bool {
        self.inner.handshake_lost
    }

    /// Whether the peer is known to have finished signing in on this
    /// session. Always for one this side dialled: the peer sent its last
    /// authentication frame before this side's sign-in could end. For one
    /// the peer dialled, once the peer has acknowledged all of this side's
    /// last authentication frame (see [`Responded`]); until then, as on a
    /// link that dropped just after this side sent it, the peer's sign-in
    /// may still time out and give the session up. False for good if the
    /// peer stopped that stream first or the connection closed before.
    pub fn peer_confirmed(&self) -> bool {
        self.inner.confirmed.get()
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.inner.conn.remote_address()
    }

    /// The settings this side uses for framing and batching.
    pub fn link(&self) -> LinkSettings {
        *lock(&self.inner.link)
    }

    /// The interval at which this side's QUIC sends a keep-alive when it
    /// has nothing else to send, as set when the connection was made.
    pub fn keep_alive(&self) -> Duration {
        self.inner.keep_alive
    }

    /// A count that grows with every authenticated packet the peer sends
    /// on this connection that acknowledges, pings or carries stream data:
    /// a live peer answers each keep-alive (§14.1), so a count that stays
    /// still for several keep-alive intervals means nothing gets through.
    pub fn heard(&self) -> u64 {
        let rx = self.inner.conn.stats().frame_rx;
        rx.acks + rx.ping + rx.stream
    }

    /// What the peer's QUIC has acknowledged of what this side sends, as
    /// a value that changes when a new acknowledgement arrives (a new
    /// round-trip sample, a congestion window grown or cut, a loss found
    /// by a later acknowledgement) and stays still while only old
    /// acknowledgements arrive, which QUIC ignores. A change shows that the
    /// peer hears this side; no change shows nothing by itself: an idle
    /// side sends nothing new to acknowledge (see [`Self::confirm`]).
    pub fn acked(&self) -> Acked {
        let path = self.inner.conn.stats().path;
        Acked {
            rtt: path.rtt,
            cwnd: path.cwnd,
            lost: path.lost_packets,
        }
    }

    /// How many requests this side has sent on the session with
    /// [`Self::call`] and its kin; [`Self::confirm`] does not count.
    pub fn requests(&self) -> u64 {
        self.inner.requests.load(Ordering::Relaxed)
    }

    /// Sends `req` on a stream of its own to learn whether the peer hears
    /// this side: resolves once the peer's QUIC has acknowledged every
    /// byte of it, or once the peer stopped the stream, which an honest
    /// peer does only once it has received it.
    ///
    /// [`Self::heard`] cannot tell this: a peer that no longer hears this
    /// side still sends its keep-alives, and they still arrive when only
    /// the direction toward the peer has died. Nor can the acknowledgements
    /// it counts, as QUIC repeats old ones in every packet until it learns
    /// they arrived. The acknowledgement of new stream data can only come
    /// from a peer that received it, and comes back without waiting on the
    /// peer's application.
    ///
    /// Resolves with an error if the connection is lost first; it sets no
    /// time limit of its own. The answer is left in the returned
    /// [`Answer`], to be read or dropped.
    pub async fn confirm(&self, req: &Request, prio: i32) -> Result<Answer, CallError> {
        let (mut send, recv) = self.inner.conn.open_bi().await?;
        let _ = send.set_priority(prio);
        frame::write(&mut send, &req.to_value())
            .await
            .map_err(write_err)?;
        let _ = send.finish();
        match send.stopped().await {
            Ok(_) => Ok(Answer { recv }),
            Err(StoppedError::ConnectionLost(e)) => Err(CallError::Connection(e)),
            Err(e) => Err(CallError::Stream(e.to_string())),
        }
    }

    /// Reclassifies the session (design §14.1: every minute, from live
    /// measurements). QUIC transport parameters stay as negotiated.
    pub fn set_link(&self, link: LinkSettings) {
        *lock(&self.inner.link) = link;
    }

    pub fn rtt(&self) -> Duration {
        self.inner.conn.rtt()
    }

    /// The smallest RTT the connection has measured (any packet size).
    pub fn min_rtt(&self) -> Duration {
        self.inner.conn.stats().path.min_rtt
    }

    /// The path's current MTU.
    pub fn path_mtu(&self) -> u16 {
        self.inner.conn.stats().path.current_mtu
    }

    /// The rate the peer stated in its Hello: the rate at which it
    /// receives from this side (§8.4 key 2, §14.6), if it stated one.
    pub fn stated_kbps(&self) -> Option<u64> {
        self.inner.stated_kbps
    }

    /// The Hello the peer sent in this session's own handshake (§8.4), as
    /// the CBOR it sent, if the authenticator kept one. Read this, not a
    /// Hello kept per peer, for what is decided on this session: when two
    /// nodes dial each other at once, each finishes two handshakes, and
    /// either may finish last.
    pub fn peer_hello(&self) -> Option<&[u8]> {
        self.inner.peer_hello.as_deref()
    }

    /// Times the peer's answers from now on (design §14.6): each answer
    /// to a request this side sends is timed over its first three
    /// datagrams, one flight at a time, and every sample goes to the
    /// session's list ([`Self::rate_samples`]), after which `sink` is
    /// called. Node sessions only: device sessions do not use it.
    pub fn time_answers(&self, sink: RateSink) {
        *lock(&self.inner.timing.sink) = Some(sink);
    }

    /// The samples this session's timed answers gave, in kbit/s, oldest
    /// first (at most [`MAX_SAMPLES`]).
    pub fn rate_samples(&self) -> Vec<f64> {
        lock(&self.inner.timing.samples).clone()
    }

    /// Forgets this session's samples, so its answers are timed again
    /// (the estimate they gave went stale).
    pub fn clear_rate_samples(&self) {
        lock(&self.inner.timing.samples).clear();
    }

    fn timing_on(&self) -> bool {
        lock(&self.inner.timing.sink).is_some()
            && lock(&self.inner.timing.samples).len() < MAX_SAMPLES
    }

    fn add_sample(&self, kbps: f64) {
        {
            let mut samples = lock(&self.inner.timing.samples);
            if samples.len() >= MAX_SAMPLES {
                return;
            }
            samples.push(kbps);
        }
        tracing::debug!(peer = %self.inner.peer, kbps, "link rate sample");
        let sink = lock(&self.inner.timing.sink).clone();
        if let Some(sink) = sink {
            sink(self);
        }
    }

    /// Sends one request whose answer is timed (a LinkProbe, op 15): it
    /// waits, within `timeout`, for any other timed flight to end.
    pub async fn call_timed(
        &self,
        req: &Request,
        prio: i32,
        timeout: Duration,
    ) -> Result<Response, CallError> {
        let slot = self.inner.timing.slot.clone();
        let permit = tokio::time::timeout(timeout, slot.acquire_owned())
            .await
            .map_err(|_| CallError::Timeout)?
            .map_err(|_| CallError::NoResponse)?;
        let mut first = None;
        self.call_frames_with(req, prio, timeout, timeout, Some(permit), |r| {
            first = Some(r);
            Ok(false)
        })
        .await?;
        first.ok_or(CallError::NoResponse)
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
        on_frame: F,
    ) -> Result<(), CallError>
    where
        F: FnMut(Response) -> Result<bool, CallError>,
    {
        let permit = if self.timing_on() {
            self.inner.timing.slot.clone().try_acquire_owned().ok()
        } else {
            None
        };
        self.call_frames_with(req, prio, first_timeout, idle_timeout, permit, on_frame)
            .await
    }

    /// [`Self::call_frames`], timing the answer when `permit` holds the
    /// session's timing slot.
    async fn call_frames_with<F>(
        &self,
        req: &Request,
        prio: i32,
        first_timeout: Duration,
        idle_timeout: Duration,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        mut on_frame: F,
    ) -> Result<(), CallError>
    where
        F: FnMut(Response) -> Result<bool, CallError>,
    {
        self.inner.requests.fetch_add(1, Ordering::Relaxed);
        // The first look is taken before the request leaves, so the look
        // before the answer's first datagram is always one of the flight's.
        let timer = permit.map(|p| FlightTimer::new(self.clone(), p));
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
        let mut recv = TimedRecv {
            recv: opened,
            timer,
            buf: Vec::new(),
            pos: 0,
        };
        let mut wait = first_timeout;
        loop {
            let next = tokio::time::timeout(wait, frame::read(&mut recv, ABSOLUTE_MAX_FRAME))
                .await
                .map_err(|_| CallError::Timeout)??;
            let Some(v) = next else {
                return Ok(());
            };
            if !on_frame(Response::from_value(v)?)? {
                if !end_arrived(&mut recv.recv).await {
                    let _ = recv.recv.stop(VarInt::from_u32(0));
                }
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

/// See [`Session::acked`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Acked {
    rtt: Duration,
    cwnd: u64,
    lost: u64,
}

/// The answer to a request sent with [`Session::confirm`].
#[derive(Debug)]
pub struct Answer {
    recv: RecvStream,
}

/// The most of an [`Answer`] that [`Answer::discard`] reads.
const DISCARD_MAX: usize = 4096;

impl Answer {
    /// Reads the answer to its end and drops it, so the stream closes
    /// without a STOP_SENDING. One still unfinished after `timeout`, or
    /// longer than a few KiB, is stopped instead.
    pub async fn discard(mut self, timeout: Duration) {
        let read = tokio::time::timeout(timeout, self.recv.read_to_end(DISCARD_MAX)).await;
        if !matches!(read, Ok(Ok(_))) {
            let _ = self.recv.stop(VarInt::from_u32(0));
        }
    }
}

/// Whether the stream's end has already arrived, with no data before it:
/// read without waiting. Once it has, dropping the stream sends nothing;
/// otherwise QUIC sends STOP_SENDING, a packet and an acknowledgement
/// that slow links pay for on every call (design §14.1).
async fn end_arrived(recv: &mut RecvStream) -> bool {
    matches!(
        tokio::time::timeout(Duration::ZERO, recv.read_chunk(1, true)).await,
        Ok(Ok(None))
    )
}

/// Times one answer's first datagrams (design §14.6): a look at the
/// connection's receive counts before the request leaves, at each wake of
/// the answer's stream, and every [`LOOK_TICK`] between.
struct FlightTimer {
    session: Session,
    started: Instant,
    tick: tokio::time::Interval,
    looks: Vec<crate::rate::Look>,
    answer: u64,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl FlightTimer {
    fn new(session: Session, permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        let mut tick = tokio::time::interval(LOOK_TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut t = Self {
            session,
            started: Instant::now(),
            tick,
            looks: Vec::new(),
            answer: 0,
            _permit: permit,
        };
        t.look();
        t
    }

    fn look(&mut self) {
        let stats = self.session.inner.conn.stats();
        let l = crate::rate::Look {
            at: self.started.elapsed(),
            datagrams: stats.udp_rx.datagrams,
            bytes: stats.udp_rx.bytes,
            answer: self.answer,
        };
        if self
            .looks
            .last()
            .is_some_and(|p| (p.datagrams, p.bytes, p.answer) == (l.datagrams, l.bytes, l.answer))
        {
            return;
        }
        if self.answer == 0 {
            // Before the answer only the latest look counts.
            self.looks.clear();
        }
        self.looks.push(l);
    }

    fn verdict(&self, ended: bool) -> crate::rate::Flight {
        let stats = self.session.inner.conn.stats();
        crate::rate::judge(
            &self.looks,
            ended,
            stats.path.min_rtt,
            stats.path.current_mtu,
        )
    }
}

/// A response stream whose first datagrams may be timed. While timed it
/// reads all that has arrived at each wake, so each look counts every
/// answer byte that arrived by then.
struct TimedRecv {
    recv: RecvStream,
    timer: Option<FlightTimer>,
    buf: Vec<u8>,
    pos: usize,
}

impl TimedRecv {
    /// Reads what has arrived into the buffer and looks. Returns the
    /// stream's end or error, if it came.
    fn fill(&mut self, cx: &mut Context<'_>) -> Option<io::Result<()>> {
        let timer = self.timer.as_mut()?;
        let mut tmp = [0u8; 16 * 1024];
        let mut rb = tokio::io::ReadBuf::new(&mut tmp);
        let mut end = None;
        match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut rb) {
            Poll::Ready(Ok(())) if rb.filled().is_empty() => end = Some(Ok(())),
            Poll::Ready(Ok(())) => {
                self.buf.extend_from_slice(rb.filled());
                timer.answer += rb.filled().len() as u64;
                timer.look();
            }
            Poll::Ready(Err(e)) => {
                self.timer = None;
                return Some(Err(e));
            }
            Poll::Pending => {
                while timer.tick.poll_tick(cx).is_ready() {
                    timer.look();
                }
            }
        }
        let verdict = timer.verdict(end.is_some());
        if verdict != crate::rate::Flight::Pending {
            tracing::trace!(?verdict, looks = ?timer.looks, "timed flight");
            let session = timer.session.clone();
            self.timer = None;
            if let Some(kbps) = verdict.kbps() {
                session.add_sample(kbps);
            }
        }
        end
    }
}

impl tokio::io::AsyncRead for TimedRecv {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let timed = this.timer.is_some();
        let end = this.fill(cx);
        if this.pos < this.buf.len() {
            let n = (this.buf.len() - this.pos).min(out.remaining());
            out.put_slice(&this.buf[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.buf.len() {
                this.buf.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match end {
            Some(r) => Poll::Ready(r),
            None if timed => Poll::Pending,
            None => tokio::io::AsyncRead::poll_read(Pin::new(&mut this.recv), cx, out),
        }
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
        // The caller ends its side with the request. Taking that end now
        // means dropping the stream sends no STOP_SENDING, which would cost
        // a packet and its acknowledgement on every call.
        end_arrived(&mut self.recv).await;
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
            abuse.record(Strike::Refusal, addr, now, &settings);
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
            abuse.record(
                Strike::Refusal,
                addr,
                start + Duration::from_secs(i as u64),
                &settings,
            );
        }
        let now = start + Duration::from_secs(7);
        assert!(abuse.is_blocked(addr, now));
        // One address's block is not a host block.
        assert_eq!(abuse.hosts_blocked, 0);
        // A neighbour behind the same NAT, on another port, is still served.
        let neighbour = SocketAddr::from(([198, 51, 100, 9], 4001));
        assert!(!abuse.is_blocked(neighbour, now));
    }

    /// Attempts given up with 0x18 before authenticating are no refusals,
    /// but have bounds of their own: past them the address, or the host,
    /// is blocked like one refused too often.
    #[test]
    fn attempts_given_up_before_authenticating_have_their_own_bounds() {
        let settings = EndpointSettings::new(b"mm1".to_vec());
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_millis(s);
        let mut abuse = Abuse::default();
        let addr = SocketAddr::from(([198, 51, 100, 10], 4000));
        for i in 0..settings.given_up_per_minute as u64 {
            abuse.record(Strike::GivenUp, addr, at(100 * i), &settings);
        }
        // Up to the bound: still served, and nothing counted as refused.
        assert!(!abuse.is_blocked(addr, at(2500)));
        assert!(abuse.refusals.is_empty());
        // Refusals keep their own, tighter count.
        for i in 0..settings.refusals_per_minute as u64 {
            abuse.record(Strike::Refusal, addr, at(2500 + i), &settings);
        }
        assert!(!abuse.is_blocked(addr, at(2600)));
        // One more given up within the minute: blocked.
        abuse.record(Strike::GivenUp, addr, at(3000), &settings);
        assert!(abuse.is_blocked(addr, at(3100)));
        assert!(!abuse.is_blocked(
            addr,
            at(3000) + settings.refusal_block + Duration::from_secs(1)
        ));

        // A fresh source port each time: the host's bound.
        let mut abuse = Abuse::default();
        for i in 0..=settings.given_up_per_minute_per_host {
            let addr = SocketAddr::from(([198, 51, 100, 11], 40_000 + i as u16));
            assert!(!abuse.is_blocked(addr, at(100 * i as u64)), "attempt {i}");
            abuse.record(Strike::GivenUp, addr, at(100 * i as u64), &settings);
        }
        let new_port = SocketAddr::from(([198, 51, 100, 11], 50_000));
        assert!(abuse.is_blocked(new_port, at(6000)), "the host is blocked");

        // Spread out, under the bound each minute: never blocked.
        let mut abuse = Abuse::default();
        for i in 0..3 * settings.given_up_per_minute as u64 {
            let now = start + Duration::from_secs(4 * i);
            assert!(!abuse.is_blocked(addr, now), "attempt {i}");
            abuse.record(Strike::GivenUp, addr, now, &settings);
        }
    }

    /// Authenticates nothing: finishes the QUIC handshake, then closes
    /// with `code`, as a dial that gives an attempt up does with 0x18.
    #[derive(Debug)]
    struct Quitter(PeerId, u32);

    impl Authenticator for Quitter {
        fn local_id(&self) -> PeerId {
            self.0
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            _expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            Box::pin(async move {
                conn.close(VarInt::from_u32(self.1), b"");
                Err(AuthError::Refused("gave up".into()))
            })
        }

        fn respond<'a>(
            &'a self,
            _conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            Box::pin(async { Err(AuthError::Refused("gave up".into())) })
        }
    }

    /// Tester's probe on #35: a dialler that closes every attempt with
    /// 0x18 before authenticating used to be let through without limit.
    /// Past its bound it is now ignored, like one refused too often.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dialler_that_keeps_giving_attempts_up_is_blocked() {
        use crate::SharedSecretTrust;
        let b = PeerId::for_test_name("b");
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.given_up_per_minute = 3;
        let peer = Arc::new(
            Transport::new(
                socket,
                settings,
                Arc::new(SharedSecretTrust::new(b, [1; 32], [2; 32])),
                2,
            )
            .unwrap(),
        );
        let ends = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn({
            let (peer, ends) = (peer.clone(), ends.clone());
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let r = peer.admit(incoming).await;
                    lock(&ends).push(r.map(|_| ()));
                }
            }
        });
        let quitter = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            EndpointSettings::new(b"mm1".to_vec()),
            Arc::new(Quitter(
                PeerId::for_test_name("q"),
                close::DUPLICATE_SESSION,
            )),
            1,
        )
        .unwrap();
        let mut link = LinkClass::Lan.settings();
        link.idle_timeout = Duration::from_secs(1);
        for _ in 0..5 {
            let _ = tokio::time::timeout(Duration::from_secs(2), quitter.dial(addr, b, link)).await;
            tokio::time::sleep(ms(100)).await;
        }
        tokio::time::sleep(ms(300)).await;
        let ends = lock(&ends);
        let given_up = ends
            .iter()
            .filter(|r| matches!(r, Err(AdmitError::GivenUp)))
            .count();
        let blocked = ends
            .iter()
            .filter(|r| matches!(r, Err(AdmitError::Blocked)))
            .count();
        // Three within the bound, a fourth past it, then ignored (each
        // packet the last dial resends shows up as one more attempt).
        assert_eq!(given_up, 4, "{ends:?}");
        assert!(blocked >= 1, "{ends:?}");
        assert_eq!(ends.len(), given_up + blocked, "{ends:?}");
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

    #[test]
    fn fresh_attempts_slow_down_while_the_peer_stays_silent() {
        let r = Redial {
            handshake: None,
            min_wait: Duration::from_millis(500),
            max_wait: Duration::from_secs(10),
            give_up: Duration::from_secs(60),
            hold: None,
            stuck_after: None,
        };
        let h = Duration::from_secs(2);
        let waits: Vec<u64> = (0..6).map(|n| r.interval(h, n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 10, 10]);
        assert_eq!(r.interval(h, u32::MAX), Duration::from_secs(10));
        assert_eq!(r.patience(h), Duration::from_millis(2250));
        // Never below the shortest wait.
        let h = Duration::from_millis(100);
        assert_eq!(r.interval(h, 0), Duration::from_millis(500));
        assert_eq!(r.patience(h), Duration::from_millis(500));
    }

    /// A dial whose first packets were lost, as on a link that was down,
    /// comes through by a fresh attempt once the peer can be reached, not
    /// after QUIC's own retransmission: three initial RTTs, 6 s here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_fresh_attempt_gets_through_once_the_peer_can_be_reached() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        // The peer's address, where for now packets go unread.
        let hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = hole.local_addr().unwrap();
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            EndpointSettings::new(b"mm1".to_vec()),
            Arc::new(SharedSecretTrust::new(a, mesh, secret)),
            1,
        )
        .unwrap();
        let mut link = LinkClass::Lan.settings();
        link.initial_rtt = Duration::from_secs(2);
        let redial = Redial {
            handshake: Some(Duration::from_millis(600)),
            min_wait: Duration::from_millis(100),
            max_wait: Duration::from_secs(1),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let start = Instant::now();
        let dial = tokio::spawn(async move {
            let s = dialler.dial_with(addr, b, link, Some(redial)).await?;
            Ok::<_, DialError>((s.peer(), s.handshake_time()))
        });
        tokio::time::sleep(Duration::from_millis(700)).await;
        // The peer comes up; what was sent before is gone with `hole`.
        drop(hole);
        let peer = Arc::new(
            Transport::new(
                std::net::UdpSocket::bind(addr).unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(b, mesh, secret)),
                2,
            )
            .unwrap(),
        );
        let admitted = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn({
            let (peer, admitted) = (peer.clone(), admitted.clone());
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let (peer, admitted) = (peer.clone(), admitted.clone());
                    tokio::spawn(async move {
                        if let Ok(s) = peer.admit(incoming).await {
                            lock(&admitted).push(s);
                        }
                    });
                }
            }
        });
        let (who, handshake) = tokio::time::timeout(Duration::from_secs(15), dial)
            .await
            .expect("dial returns")
            .unwrap()
            .expect("dial succeeds");
        let took = start.elapsed();
        assert_eq!(who, b);
        assert!(took < Duration::from_secs(3), "took {took:?}");
        // The attempt that got through started after the peer came up.
        assert!(handshake < Duration::from_secs(1), "{handshake:?}");
    }

    /// Answers authentication like [`crate::SharedSecretTrust`], a while
    /// late: a slow link, or a lost packet that QUIC resends.
    #[derive(Debug)]
    struct SlowTrust(crate::SharedSecretTrust, Duration);

    impl Authenticator for SlowTrust {
        fn local_id(&self) -> PeerId {
            self.0.local_id()
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            self.0.initiate(conn, expected)
        }

        fn respond<'a>(
            &'a self,
            conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            Box::pin(async move {
                tokio::time::sleep(self.1).await;
                self.0.respond(conn).await
            })
        }
    }

    /// An authentication that is merely slow is not cut off by the fresh
    /// attempts of its dial once the peer has confirmed the handshake:
    /// the peer may have registered it already.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_authentication_is_not_cut_off_by_fresh_attempts() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            EndpointSettings::new(b"mm1".to_vec()),
            Arc::new(SharedSecretTrust::new(a, mesh, secret)),
            1,
        )
        .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let slow = SlowTrust(SharedSecretTrust::new(b, mesh, secret), ms(1500));
        let peer = Arc::new(
            Transport::new(
                socket,
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(slow),
                2,
            )
            .unwrap(),
        );
        let admitted = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn({
            let (peer, admitted) = (peer.clone(), admitted.clone());
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let (peer, admitted) = (peer.clone(), admitted.clone());
                    tokio::spawn(async move {
                        if let Ok(s) = peer.admit(incoming).await {
                            lock(&admitted).push(s);
                        }
                    });
                }
            }
        });
        // Fresh attempts every 100 ms while authentication takes 1.5 s.
        let redial = Redial {
            handshake: Some(ms(50)),
            min_wait: ms(100),
            max_wait: ms(100),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let s = tokio::time::timeout(
            Duration::from_secs(10),
            dialler.dial_with(addr, b, LinkClass::Lan.settings(), Some(redial)),
        )
        .await
        .expect("dial returns")
        .expect("dial succeeds");
        tokio::time::sleep(ms(500)).await;
        let admitted = lock(&admitted);
        assert_eq!(admitted.len(), 1, "one attempt authenticated");
        assert!(!s.is_closed() && !admitted[0].is_closed());
    }

    /// A dialler that never finishes signing in: it sends nothing, or,
    /// with `.1`, the first bytes of its frame that long after its
    /// handshake, and then waits.
    #[derive(Debug)]
    struct Stalled(crate::SharedSecretTrust, Option<Duration>);

    impl Authenticator for Stalled {
        fn local_id(&self) -> PeerId {
            self.0.local_id()
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            _expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            Box::pin(async move {
                if let Some(after) = self.1 {
                    tokio::time::sleep(after).await;
                    let (mut send, _recv) = conn
                        .open_bi()
                        .await
                        .map_err(|e| AuthError::Connection(e.to_string()))?;
                    let _ = send.write_all(&[0, 0, 0x40]).await;
                    std::future::pending::<()>().await;
                }
                std::future::pending().await
            })
        }

        fn respond<'a>(
            &'a self,
            conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            self.0.respond(conn)
        }
    }

    const SLOW_SIGN_IN_LIMIT: Duration = Duration::from_millis(1800);

    /// A dialler signing in with `dialler` (by default as itself), and a
    /// peer whose sign-in answers `answer_after` late, both with a sign-in
    /// limit of 1.8 s, the peer reached through a relay that holds each
    /// way `hold`. The relay lets Initial-only datagrams through at once,
    /// so the dialler's handshake measures a round trip of about `hold`
    /// and finishes `hold` after its first packet, the peer's `hold`
    /// later. Returns the dialler, the relay's address and the peer's
    /// `admit`.
    async fn slow_sign_in(
        hold: Duration,
        dialler: Option<Stalled>,
        answer_after: Duration,
    ) -> (
        Transport,
        SocketAddr,
        tokio::task::JoinHandle<Result<Session, AdmitError>>,
    ) {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.auth_timeout_min = SLOW_SIGN_IN_LIMIT;
        // The peer's limit is the bare minimum too.
        settings.server_link.initial_rtt = ms(100);
        settings.refusal_delay = (ms(200), ms(200));
        let auth: Arc<dyn Authenticator> = match dialler {
            Some(stalled) => Arc::new(stalled),
            None => Arc::new(SharedSecretTrust::new(a, mesh, secret)),
        };
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            settings.clone(),
            auth,
            1,
        )
        .unwrap();
        let slow = SlowTrust(SharedSecretTrust::new(b, mesh, secret), answer_after);
        let peer = Arc::new(
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                settings,
                Arc::new(slow),
                2,
            )
            .unwrap(),
        );
        let via = relay(peer.local_addr().unwrap(), hold, hold).await;
        let admitted =
            tokio::spawn(async move { peer.admit(peer.incoming().await.unwrap()).await });
        (dialler, via, admitted)
    }

    /// The peer's limit on a sign-in starts when its side of the handshake
    /// finishes, a trip after the dialler's, and its answer takes a trip
    /// back: a dialler that waited only the same limit gave up on a slow
    /// link while an answer the peer sent within its limit was on its way
    /// (seen on 9.6 kbit/s with 1 s each way). Through [`slow_sign_in`]'s
    /// relay holding 1 s each way, a peer that answers 300 ms into its
    /// 1.8 s limit is heard 2.3 s after the dialler's handshake: 500 ms
    /// past the bare limit, and 500 ms within the 2.8 s that the measured
    /// round trip makes it. So too for a dial whose [`Redial::give_up`]
    /// is no longer than the bare limit: an authentication under way runs
    /// to its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dialler_waits_a_round_trip_past_the_peers_sign_in_limit() {
        let b = PeerId::for_test_name("b");
        let link = LinkClass::Lan.settings();
        assert_eq!(
            auth_timeout(SLOW_SIGN_IN_LIMIT, link.initial_rtt),
            SLOW_SIGN_IN_LIMIT
        );
        let redial = Redial {
            handshake: None,
            min_wait: ms(500),
            max_wait: Duration::from_secs(10),
            give_up: SLOW_SIGN_IN_LIMIT,
            hold: None,
            stuck_after: None,
        };
        let hold = Duration::from_secs(1);
        let one = async {
            let (dialler, via, admitted) = slow_sign_in(hold, None, ms(300)).await;
            let dialled = tokio::time::timeout(Duration::from_secs(10), dialler.dial(via, b, link))
                .await
                .expect("dial returns");
            (dialled, admitted.await.unwrap())
        };
        let redialled = async {
            let (dialler, via, admitted) = slow_sign_in(hold, None, ms(300)).await;
            let dial = dialler.dial_with(via, b, link, Some(redial));
            let dialled = tokio::time::timeout(Duration::from_secs(10), dial)
                .await
                .expect("dial returns");
            (dialled, admitted.await.unwrap())
        };
        let (one, redialled) = tokio::join!(one, redialled);
        for (dialled, admitted) in [one, redialled] {
            let dialled = dialled.expect("the dialler waits for the peer's answer");
            assert_eq!(dialled.peer(), b);
            let admitted = admitted.expect("admitted");
            tokio::time::sleep(ms(100)).await;
            assert!(!dialled.is_closed() && !admitted.is_closed());
        }
    }

    /// A sign-in that never ends: the peer's limit runs out first, and the
    /// dialler's 0x18 comes a round trip later, as the dialler waits that
    /// much longer. Where nothing of the sign-in came, the peer still
    /// counts it as given up, as before its limit: through
    /// [`slow_sign_in`]'s relay holding 600 ms each way, its limit runs
    /// out 3.0 s in, the 0x18 arrives at 3.6 s, and it waits for one
    /// until 4.4 s (the refusal's delay and its round trip of about
    /// 1.2 s). Where part of a sign-in came, it is a refusal, as before:
    /// also where it came only after the limit, within that wait, and
    /// before the 0x18 (sent 2.1 s after the dialler's handshake at about
    /// 0.6 s, it arrives at about 3.3 s).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_sign_in_given_up_past_the_peers_limit_is_no_refusal() {
        let b = PeerId::for_test_name("b");
        let (mesh, secret) = ([1; 32], [2; 32]);
        let stalled = |part_after| {
            Some(Stalled(
                crate::SharedSecretTrust::new(PeerId::for_test_name("a"), mesh, secret),
                part_after,
            ))
        };
        let run = |part_after: Option<Duration>| async move {
            let (dialler, via, admitted) =
                slow_sign_in(ms(600), stalled(part_after), Duration::from_secs(30)).await;
            let dialled = tokio::time::timeout(
                Duration::from_secs(10),
                dialler.dial(via, b, LinkClass::Lan.settings()),
            )
            .await
            .expect("dial returns");
            assert!(dialled.is_err());
            tokio::time::timeout(Duration::from_secs(10), admitted)
                .await
                .expect("admit returns")
                .unwrap()
        };
        let (silent, partly, late) =
            tokio::join!(run(None), run(Some(Duration::ZERO)), run(Some(ms(2100))));
        assert!(matches!(silent, Err(AdmitError::GivenUp)), "{silent:?}");
        for refused in [partly, late] {
            assert!(
                matches!(refused, Err(AdmitError::Auth(AuthError::Timeout))),
                "{refused:?}"
            );
        }
    }

    /// A dialler that sends the first bytes of its sign-in and then
    /// watches the stream: whether the peer's end of it ends (a FIN or a
    /// STOP_SENDING) before the connection closes. Notes whether it ended
    /// before the close, and what ended it, in `.1`.
    #[derive(Debug)]
    struct Watching(PeerId, Arc<Mutex<Option<(bool, String)>>>);

    impl Authenticator for Watching {
        fn local_id(&self) -> PeerId {
            self.0
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            _expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            Box::pin(async move {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| AuthError::Connection(e.to_string()))?;
                // A frame of 64 bytes, one of them sent.
                let _ = send.write_all(&[0x40, 0x40, 0xa1]).await;
                let what = tokio::select! {
                    r = recv.read_chunk(usize::MAX, true) => format!("read: {r:?}"),
                    s = send.stopped() => format!("stopped: {s:?}"),
                };
                let before_close = conn.close_reason().is_none();
                *lock(&self.1) = Some((before_close, what));
                conn.closed().await;
                Err(AuthError::Refused("watched".into()))
            })
        }

        fn respond<'a>(
            &'a self,
            _conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            Box::pin(async { Err(AuthError::Refused("dials only".into())) })
        }
    }

    /// A refused peer learns nothing before the close, not even from its
    /// sign-in stream ending. An authentication that times out has
    /// accepted that stream: dropping it then would send a FIN and a
    /// STOP_SENDING at once, a refusal's delay ahead of the 0x10 close.
    /// A dialler that sends part of its AuthInit and then stalls past the
    /// peer's 300 ms limit sees the stream end only with the close.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_timed_out_sign_in_keeps_its_stream_open_until_the_close() {
        use crate::SharedSecretTrust;
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.auth_timeout_min = ms(300);
        settings.server_link.initial_rtt = ms(50);
        settings.refusal_delay = (ms(300), ms(300));
        let peer = Arc::new(
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                settings,
                Arc::new(SharedSecretTrust::new(b, [1; 32], [2; 32])),
                2,
            )
            .unwrap(),
        );
        let admitted = tokio::spawn({
            let peer = peer.clone();
            async move { peer.admit(peer.incoming().await.unwrap()).await }
        });
        // The dialler's own limit is far longer: only the peer gives up.
        let mut dialler_settings = EndpointSettings::new(b"mm1".to_vec());
        dialler_settings.auth_timeout_min = Duration::from_secs(10);
        let seen = Arc::new(Mutex::new(None));
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            dialler_settings,
            Arc::new(Watching(a, seen.clone())),
            1,
        )
        .unwrap();
        let dialled = tokio::time::timeout(
            Duration::from_secs(5),
            dialler.dial(peer.local_addr().unwrap(), b, LinkClass::Lan.settings()),
        )
        .await
        .expect("dial returns");
        assert!(dialled.is_err());
        let admitted = tokio::time::timeout(Duration::from_secs(5), admitted)
            .await
            .expect("admit returns")
            .unwrap();
        assert!(
            matches!(admitted, Err(AdmitError::Auth(AuthError::Timeout))),
            "{admitted:?}"
        );
        let (before_close, what) = lock(&seen).clone().expect("the dialler signed in");
        assert!(
            !before_close,
            "the sign-in stream ended before the close: {what}"
        );
    }

    /// Both ends measure the handshake: the peer that was dialled, from
    /// the dialler's first packet to its last handshake packet. Through a
    /// relay that holds the dialled peer's packets back 300 ms, and the
    /// dialler's after its Initials 200 ms, the dialler waits about 300 ms
    /// for the peer's answer, and the peer about 500 ms for the
    /// dialler's Finished.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn both_ends_of_a_session_know_how_long_its_handshake_took() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        let via = relay(peer.local_addr().unwrap(), ms(200), ms(300)).await;
        let admitted = tokio::spawn({
            let peer = peer.clone();
            async move { peer.admit(peer.incoming().await.unwrap()).await }
        });
        let dialled = tokio::time::timeout(
            Duration::from_secs(10),
            dialler.dial(via, b, LinkClass::Lan.settings()),
        )
        .await
        .expect("dial returns")
        .expect("dial succeeds");
        let admitted = admitted.await.unwrap().expect("admitted");
        let (d, p) = (dialled.handshake_time(), admitted.handshake_time());
        assert!(d >= ms(280) && d < ms(1000), "dialler: {d:?}");
        assert!(p >= ms(480) && p < ms(1200), "peer: {p:?}");
    }

    /// Row 45: neither end of a call sends STOP_SENDING. Each reads the
    /// other's end of stream before it lets the stream go; quinn sends
    /// one for a stream dropped unfinished, a packet and an
    /// acknowledgement a slow link pays for on every call. Connection IDs
    /// are [`CID_LEN`] bytes, and the check byte turns stray ones away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_call_leaves_no_stream_to_stop() {
        use crate::SharedSecretTrust;
        use quinn_proto::ConnectionIdGenerator as _;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        let to = peer.local_addr().unwrap();
        let admitted = tokio::spawn({
            let peer = peer.clone();
            async move { peer.admit(peer.incoming().await.unwrap()).await }
        });
        let dialled = dialler
            .dial(to, b, LinkClass::Lan.settings())
            .await
            .unwrap();
        let admitted = admitted.await.unwrap().unwrap();
        // Authentication's own streams are not what this test is about.
        tokio::time::sleep(ms(300)).await;
        let stops = |s: &Session| {
            let f = s.inner.conn.stats().frame_tx;
            (f.stop_sending, f.reset_stream)
        };
        let before = (stops(&dialled), stops(&admitted));
        let server = tokio::spawn({
            let admitted = admitted.clone();
            async move {
                for _ in 0..3 {
                    let stream = admitted.accept_stream().await.unwrap();
                    let req = stream.read(Duration::from_secs(5)).await.unwrap();
                    req.respond(&Response::ok(Value::Uint(7))).await.unwrap();
                }
            }
        });
        for _ in 0..3 {
            let r = dialled
                .call(&Request::new(1, Value::Uint(1)), 0, Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(r.body, Value::Uint(7));
        }
        server.await.unwrap();
        tokio::time::sleep(ms(300)).await;
        assert_eq!(
            (stops(&dialled), stops(&admitted)),
            before,
            "a stream was stopped or reset"
        );

        let mut cids = ShortCids::new();
        let cid = cids.generate_cid();
        assert_eq!(cid.len(), CID_LEN);
        assert!(cids.validate(&cid).is_ok());
        let mut bad = [0; CID_LEN];
        bad.copy_from_slice(&cid);
        bad[CID_LEN - 1] ^= 1;
        assert!(cids.validate(&quinn::ConnectionId::new(&bad)).is_err());
        assert!(cids.validate(&quinn::ConnectionId::new(&[0; 8])).is_err());
    }

    /// A session the peer dialled is confirmed only once the peer has this
    /// side's AuthAccept: until then the peer's sign-in may still time out
    /// and give it up. Through a relay that holds this side's datagrams
    /// back 0.6 s, the AuthAccept is on its way for that long after the
    /// session is up here. The dialler's end is confirmed at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_the_peer_dialled_is_confirmed_once_the_peer_has_the_accept() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        let via = relay(peer.local_addr().unwrap(), ms(0), ms(600)).await;
        let dial = tokio::spawn(async move {
            let s = dialler.dial(via, b, LinkClass::Lan.settings()).await;
            (s, dialler)
        });
        let admitted = tokio::time::timeout(
            Duration::from_secs(10),
            peer.admit(peer.incoming().await.unwrap()),
        )
        .await
        .expect("admit returns")
        .expect("admitted");
        assert!(
            !admitted.peer_confirmed(),
            "the AuthAccept is still on its way"
        );
        let (dialled, _dialler) = dial.await.unwrap();
        let dialled = dialled.expect("dial succeeds");
        assert!(dialled.peer_confirmed());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !admitted.peer_confirmed() {
            assert!(Instant::now() < deadline, "never confirmed");
            tokio::time::sleep(ms(20)).await;
        }
        assert!(!admitted.is_closed());
    }

    /// Honest sign-ins, one after another as fast as they go: every
    /// admitted session is confirmed soon after it is up. An initiator
    /// that dropped its sign-in stream after the AuthAccept frame sent
    /// STOP_SENDING, which now and then overtook the acknowledgement, and
    /// the session stayed unconfirmed while it was open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_honest_sign_in_is_confirmed() {
        use crate::SharedSecretTrust;
        // Without the fix, 4 to 15 of 300 stayed unconfirmed here.
        let pairs: u64 = 300;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let mut never = Vec::new();
        for i in 0..pairs {
            let (dialler, peer) = (transport(a, 100 + i), Arc::new(transport(b, 7 + i)));
            let to = peer.local_addr().unwrap();
            let dial = tokio::spawn(async move {
                let s = dialler.dial(to, b, LinkClass::Lan.settings()).await;
                (s, dialler)
            });
            let admitted = tokio::time::timeout(
                Duration::from_secs(10),
                peer.admit(peer.incoming().await.unwrap()),
            )
            .await
            .expect("admit returns")
            .expect("admitted");
            let deadline = Instant::now() + Duration::from_secs(3);
            while !admitted.peer_confirmed() && Instant::now() < deadline {
                tokio::time::sleep(ms(1)).await;
            }
            let (dialled, _dialler) = dial.await.unwrap();
            let _dialled = dialled.expect("dial succeeds");
            assert!(!admitted.is_closed());
            if !admitted.peer_confirmed() {
                never.push(i);
            }
        }
        assert!(
            never.is_empty(),
            "{} of {pairs} honest sessions never confirmed: {never:?}",
            never.len()
        );
    }

    /// A handshake whose packets had to be resent says so: its time holds
    /// the wait for the resending. Here the peer's first answer is lost;
    /// the same handshake with nothing lost says it lost nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handshake_that_lost_packets_says_so() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        // The peer resends its lost answer one probe timeout after sending
        // it: three initial RTTs. With the server's cautious 1 s that alone
        // took 3 s; the dialler's 100 ms here is just as good a guess.
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.server_link.initial_rtt = ms(100);
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                settings.clone(),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        for drop_first_answer in [false, true] {
            let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
            let (via, _) =
                relay_counting(peer.local_addr().unwrap(), ms(0), ms(0), drop_first_answer).await;
            let admitted = tokio::spawn({
                let peer = peer.clone();
                async move { peer.admit(peer.incoming().await.unwrap()).await }
            });
            let mut link = LinkClass::Lan.settings();
            link.initial_rtt = ms(100);
            let dialled = tokio::time::timeout(Duration::from_secs(10), dialler.dial(via, b, link))
                .await
                .expect("dial returns")
                .expect("dial succeeds");
            let admitted = admitted.await.unwrap().expect("admitted");
            assert_eq!(admitted.handshake_lost(), drop_first_answer);
            if !drop_first_answer {
                assert!(!dialled.handshake_lost());
            }
        }
    }

    /// A dialler that sends a proof that fails and then closes with 0x18
    /// is refused, not one that gave its attempt up: only an attempt lost
    /// before its proof was checked counts as given up.
    #[test]
    fn only_an_unchecked_attempt_closed_as_duplicate_is_given_up() {
        let lost = AuthError::Connection("closed".into());
        assert!(gave_up_unchecked(&lost, true));
        assert!(!gave_up_unchecked(&lost, false));
        assert!(!gave_up_unchecked(
            &AuthError::Refused("bad proof".into()),
            true
        ));
        assert!(!gave_up_unchecked(&AuthError::Status(0x11), true));
        assert!(!gave_up_unchecked(&AuthError::Timeout, true));
    }

    /// Dials to one address start at most half the given-up bound in fresh
    /// attempts a minute, however short their waits: the peer counts each
    /// attempt given up, and an honest dialler must not reach its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fresh_attempts_keep_under_the_peers_given_up_bound() {
        use crate::SharedSecretTrust;
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        // Where the attempts go unanswered: it counts them by their
        // source connection IDs.
        let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = hole.local_addr().unwrap();
        let attempts = Attempts::default();
        tokio::spawn({
            let attempts = attempts.clone();
            async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, _)) = hole.recv_from(&mut buf).await {
                    note_attempt(&buf[..n], &attempts);
                }
            }
        });
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.given_up_per_minute = 8;
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            settings,
            Arc::new(SharedSecretTrust::new(a, [1; 32], [2; 32])),
            1,
        )
        .unwrap();
        // Fresh attempts due every 10 ms.
        let redial = Redial {
            handshake: Some(ms(20)),
            min_wait: ms(10),
            max_wait: ms(10),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let dial = tokio::spawn(async move {
            dialler
                .dial_with(addr, b, LinkClass::Lan.settings(), Some(redial))
                .await
        });
        tokio::time::sleep(ms(1000)).await;
        dial.abort();
        // The first attempt and four fresh ones.
        assert_eq!(lock(&attempts).len(), 5);
    }

    /// Tester's second look at #35: while the owner holds a session with
    /// the peer (the peer's own dial came through first), the dial starts
    /// no fresh attempt, and starts them again once that is over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_dial_starts_no_fresh_attempt() {
        use crate::SharedSecretTrust;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        // Where the attempts go unanswered: it counts them by their
        // source connection IDs.
        let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = hole.local_addr().unwrap();
        let attempts = Attempts::default();
        tokio::spawn({
            let attempts = attempts.clone();
            async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, _)) = hole.recv_from(&mut buf).await {
                    note_attempt(&buf[..n], &attempts);
                }
            }
        });
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            EndpointSettings::new(b"mm1".to_vec()),
            Arc::new(SharedSecretTrust::new(a, [1; 32], [2; 32])),
            1,
        )
        .unwrap();
        let held = Arc::new(AtomicBool::new(true));
        // Fresh attempts due every 100 ms, unless held.
        let redial = Redial {
            handshake: Some(ms(200)),
            min_wait: ms(100),
            max_wait: ms(100),
            give_up: Duration::from_secs(20),
            stuck_after: None,
            hold: Some(Hold::new({
                let held = held.clone();
                move || held.load(Ordering::SeqCst)
            })),
        };
        let dial = tokio::spawn(async move {
            dialler
                .dial_with(addr, b, LinkClass::Lan.settings(), Some(redial))
                .await
        });
        tokio::time::sleep(ms(550)).await;
        assert_eq!(lock(&attempts).len(), 1, "only the first attempt");
        held.store(false, Ordering::SeqCst);
        tokio::time::sleep(ms(350)).await;
        dial.abort();
        assert!(lock(&attempts).len() >= 3, "fresh attempts once released");
    }

    /// Tester's second look at #35: on a slow link where both ends dial
    /// at once, the peer's own dial is heard here while ours waits on the
    /// peer, and a fresh attempt would only delay both. While the peer's
    /// dial is heard, no fresh attempt starts; once it is quiet, they do.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dial_that_hears_the_peers_own_dial_starts_no_fresh_attempt() {
        use crate::SharedSecretTrust;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let hole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = hole.local_addr().unwrap();
        let attempts = Attempts::default();
        tokio::spawn({
            let attempts = attempts.clone();
            async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, _)) = hole.recv_from(&mut buf).await {
                    note_attempt(&buf[..n], &attempts);
                }
            }
        });
        let dialler = Arc::new(
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(a, [1; 32], [2; 32])),
                1,
            )
            .unwrap(),
        );
        // The peer's own dial, as this end hears it.
        let peer_dials = Arc::new(AtomicBool::new(true));
        tokio::spawn({
            let (dialler, peer_dials) = (dialler.clone(), peer_dials.clone());
            async move {
                while peer_dials.load(Ordering::SeqCst) {
                    lock(&dialler.inbound)
                        .entry(host_of(addr.ip()))
                        .or_default()
                        .heard += 1;
                    tokio::time::sleep(ms(30)).await;
                }
            }
        });
        let redial = Redial {
            handshake: Some(ms(200)),
            min_wait: ms(100),
            max_wait: ms(100),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let dial = tokio::spawn({
            let dialler = dialler.clone();
            async move {
                dialler
                    .dial_with(addr, b, LinkClass::Lan.settings(), Some(redial))
                    .await
            }
        });
        tokio::time::sleep(ms(550)).await;
        assert_eq!(lock(&attempts).len(), 1, "only the first attempt");
        peer_dials.store(false, Ordering::SeqCst);
        tokio::time::sleep(ms(450)).await;
        dial.abort();
        assert!(lock(&attempts).len() >= 3, "fresh attempts once quiet");
    }

    /// What a peer's dial here is heard to send: its QUIC handshake, and
    /// its authentication's datagrams. It only grows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_peers_own_dial_is_heard() {
        use crate::SharedSecretTrust;
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, [1; 32], [2; 32])),
                seed,
            )
            .unwrap()
        };
        let (here, peer) = (Arc::new(transport(a, 1)), transport(b, 2));
        let from = peer.local_addr().unwrap();
        assert_eq!(here.heard_inbound(from), 0);
        let admitted = tokio::spawn({
            let here = here.clone();
            async move { here.admit(here.incoming().await.unwrap()).await }
        });
        let dialled = peer
            .dial(here.local_addr().unwrap(), a, LinkClass::Lan.settings())
            .await
            .expect("dial succeeds");
        admitted.await.unwrap().expect("admitted");
        let heard = here.heard_inbound(from);
        // Handshaken, and at least the proof.
        assert!(heard >= 2, "{heard}");
        dialled.close(close::NORMAL, b"");
        tokio::time::sleep(ms(100)).await;
        assert_eq!(here.heard_inbound(from), heard, "no longer counted, kept");
    }

    /// A handshake begun is not the peer's dial heard: on a flapping link
    /// an Initial gets through now and then, and holding back for it kept
    /// back the fresh attempt that would have come through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handshake_begun_is_not_the_peers_dial_heard() {
        use crate::SharedSecretTrust;
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, [1; 32], [2; 32])),
                seed,
            )
            .unwrap()
        };
        let (here, peer) = (Arc::new(transport(a, 1)), transport(b, 2));
        tokio::spawn({
            let here = here.clone();
            async move {
                while let Some(incoming) = here.incoming().await {
                    let here = here.clone();
                    tokio::spawn(async move { drop(here.admit(incoming).await) });
                }
            }
        });
        // The peer's Initials get here; the rest of its handshake does not.
        let (relay, attempts) = stalling_relay(here.local_addr().unwrap(), ms(5000)).await;
        let dial =
            tokio::spawn(async move { peer.dial(relay, a, LinkClass::Lan.settings()).await });
        let start = Instant::now();
        while lock(&attempts).is_empty() {
            assert!(start.elapsed() < ms(2000), "no Initial got through");
            tokio::time::sleep(ms(10)).await;
        }
        tokio::time::sleep(ms(300)).await;
        assert_eq!(here.heard_inbound(relay), 0);
        dial.abort();
    }

    /// A relay to `peer` that for the first `stall` holds up the dialler's
    /// side of every handshake: it drops the dialler's datagrams beyond
    /// its Initials. Its authentication waits unconfirmed, while the
    /// relay keeps it hearing the peer by sending the peer's last
    /// datagram again every 20 ms. It counts the attempts that reach the
    /// peer.
    async fn stalling_relay(peer: SocketAddr, stall: Duration) -> (SocketAddr, Attempts) {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let attempts = Attempts::default();
        let last = Arc::new(Mutex::new(None::<(Vec<u8>, SocketAddr)>));
        let until = Instant::now() + stall;
        tokio::spawn({
            let (socket, last) = (socket.clone(), last.clone());
            async move {
                while Instant::now() < until {
                    tokio::time::sleep(ms(20)).await;
                    let again = lock(&last).clone();
                    if let Some((data, to)) = again {
                        let _ = socket.send_to(&data, to).await;
                    }
                }
            }
        });
        tokio::spawn({
            let attempts = attempts.clone();
            async move {
                let mut dialler = None;
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let data = buf[..n].to_vec();
                    let stalled = Instant::now() < until;
                    let to = if from == peer {
                        let Some(d) = dialler else { continue };
                        if stalled {
                            *lock(&last) = Some((data.clone(), d));
                        }
                        d
                    } else {
                        dialler = Some(from);
                        note_attempt(&data, &attempts);
                        if stalled && beyond_initial(&data) {
                            continue;
                        }
                        peer
                    };
                    let _ = socket.send_to(&data, to).await;
                }
            }
        });
        (addr, attempts)
    }

    /// An authentication that still hears the peer is taken for slow, not
    /// stuck: no fresh attempt joins it. Through a [`stalling_relay`] that
    /// stalls 1.5 s, with fresh attempts due every 100 ms, the first
    /// attempt is the only one to reach the peer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_authentication_that_still_hears_the_peer_is_not_joined() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        tokio::spawn({
            let peer = peer.clone();
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let peer = peer.clone();
                    tokio::spawn(async move { peer.admit(incoming).await });
                }
            }
        });
        let stall = ms(1500);
        let (via, attempts) = stalling_relay(peer.local_addr().unwrap(), stall).await;
        // No handshake expected: the dial times its fresh attempts by the
        // first one's, so none starts before it comes through.
        let redial = Redial {
            handshake: None,
            min_wait: ms(100),
            max_wait: ms(100),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let dial = tokio::spawn(async move {
            dialler
                .dial_with(via, b, LinkClass::Lan.settings(), Some(redial))
                .await
        });
        tokio::time::sleep(stall - ms(100)).await;
        let n = lock(&attempts).len();
        dial.abort();
        assert_eq!(n, 1, "attempts that reached the peer");
    }

    /// Design §8.7 (b), row 44: where the link's rate is known to be at
    /// least 32 kbit/s, an authentication that still hears the peer counts
    /// as slow only while its attempt has run less than
    /// [`Redial::stuck_after`]; past it, a fresh attempt joins it. Through
    /// the same [`stalling_relay`] as above, with a limit of 0.5 s, a
    /// second attempt reaches the peer before the stall ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_authentication_heard_past_its_limit_is_joined() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        tokio::spawn({
            let peer = peer.clone();
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let peer = peer.clone();
                    tokio::spawn(async move { peer.admit(incoming).await });
                }
            }
        });
        let stall = ms(1500);
        let (via, attempts) = stalling_relay(peer.local_addr().unwrap(), stall).await;
        let redial = Redial {
            handshake: None,
            min_wait: ms(100),
            max_wait: ms(100),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: Some(ms(500)),
        };
        let dial = tokio::spawn(async move {
            dialler
                .dial_with(via, b, LinkClass::Lan.settings(), Some(redial))
                .await
        });
        tokio::time::sleep(stall - ms(100)).await;
        let n = lock(&attempts).len();
        dial.abort();
        assert!(n >= 2, "attempts that reached the peer: {n}");
    }

    /// Whether a QUIC datagram carries more than Initial packets: a
    /// Handshake or 1-RTT packet (the dialler's Finished, or data).
    fn beyond_initial(d: &[u8]) -> bool {
        fn varint(b: &[u8]) -> (usize, usize) {
            let n = 1 << (b[0] >> 6);
            let mut v = u64::from(b[0] & 0x3f);
            for x in &b[1..n] {
                v = (v << 8) | u64::from(*x);
            }
            (v as usize, n)
        }
        let mut i = 0;
        while i < d.len() {
            // A short header (1-RTT), or a long one of another type. The
            // fixed bit may be greased, so it says nothing.
            let first = d[i];
            if first & 0x80 == 0 || (first >> 4) & 0x3 != 0 {
                return true;
            }
            // An Initial: version, connection ids, token, length.
            let mut j = i + 5;
            j += 1 + d[j] as usize;
            j += 1 + d[j] as usize;
            let (token, n) = varint(&d[j..]);
            j += n + token;
            let (len, n) = varint(&d[j..]);
            i = j + n + len;
        }
        false
    }

    /// A UDP relay to `peer` that holds every datagram from the peer back
    /// by `down`, and every one to it that carries more than Initials by
    /// `up`: like a slow link where the dialler's Finished waits behind
    /// what it sent before, while each fresh attempt's first packet goes
    /// out at once.
    async fn relay(peer: SocketAddr, up: Duration, down: Duration) -> SocketAddr {
        relay_counting(peer, up, down, false).await.0
    }

    /// The attempts that reached a relay, by their source connection IDs.
    type Attempts = Arc<Mutex<std::collections::HashSet<Vec<u8>>>>;

    /// Notes the attempt a datagram from the dialler belongs to, if it is
    /// a long-header one: its source connection ID is the attempt's own.
    fn note_attempt(data: &[u8], attempts: &Attempts) {
        if let Some(cid) = source_cid(data) {
            lock(attempts).insert(cid.to_vec());
        }
    }

    /// The source connection ID of a long-header datagram.
    fn source_cid(data: &[u8]) -> Option<&[u8]> {
        if data.len() > 6 && data[0] & 0x80 != 0 {
            let at = 7 + usize::from(data[5]);
            let len = data.get(at - 1).map_or(0, |n| usize::from(*n));
            data.get(at..at + len)
        } else {
            None
        }
    }

    /// The destination connection ID of a datagram, given the length of
    /// those its receiver chose: a short header does not carry it.
    fn destination_cid(data: &[u8], short_len: usize) -> Option<&[u8]> {
        if data.len() > 6 && data[0] & 0x80 != 0 {
            data.get(6..6 + usize::from(data[5]))
        } else {
            data.get(1..1 + short_len)
        }
    }

    /// Like [`relay`], counting the dialler's attempts, and, with
    /// `drop_first_answer`, losing the peer's first datagram.
    async fn relay_counting(
        peer: SocketAddr,
        up: Duration,
        down: Duration,
        drop_first_answer: bool,
    ) -> (SocketAddr, Attempts) {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let attempts = Attempts::default();
        // One queue each way: datagrams that share a delay leave in the
        // order they came. Each on a timer of its own, several due in one
        // millisecond left in any order, and a handshake whose packets
        // were swapped could stall for seconds (the dial then took 8.8 s
        // in about one run in three, not 0.8 s).
        let (up_queue, down_queue) = (in_order(socket.clone()), in_order(socket.clone()));
        tokio::spawn({
            let attempts = attempts.clone();
            async move {
                let mut dialler = None;
                let mut drop_next = drop_first_answer;
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let data = buf[..n].to_vec();
                    let (to, delay) = if from == peer {
                        let Some(d) = dialler else { continue };
                        if std::mem::take(&mut drop_next) {
                            continue;
                        }
                        (d, down)
                    } else {
                        dialler = Some(from);
                        note_attempt(&data, &attempts);
                        let delay = if beyond_initial(&data) {
                            up
                        } else {
                            Duration::ZERO
                        };
                        (peer, delay)
                    };
                    if delay.is_zero() {
                        // In order: a datagram overtaking another would
                        // look like a lost packet to the receiver.
                        let _ = socket.send_to(&data, to).await;
                        continue;
                    }
                    let queue = if to == peer { &up_queue } else { &down_queue };
                    let _ = queue.send((tokio::time::Instant::now() + delay, data, to));
                }
            }
        });
        (addr, attempts)
    }

    /// A queue that sends each datagram from `socket` at its time, in the
    /// order they were queued.
    fn in_order(
        socket: Arc<tokio::net::UdpSocket>,
    ) -> mpsc::UnboundedSender<(tokio::time::Instant, Vec<u8>, SocketAddr)> {
        let (tx, mut rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>, SocketAddr)>();
        tokio::spawn(async move {
            while let Some((at, data, to)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                let _ = socket.send_to(&data, to).await;
            }
        });
        tx
    }

    /// Authenticates like [`crate::SharedSecretTrust`], but the dialler
    /// takes a while to finish once it has the peer's answer, as on a
    /// slow link: the peer has registered the session long before.
    #[derive(Debug)]
    struct SlowFinish(crate::SharedSecretTrust, Duration);

    impl Authenticator for SlowFinish {
        fn local_id(&self) -> PeerId {
            self.0.local_id()
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            Box::pin(async move {
                let r = self.0.initiate(conn, expected).await;
                tokio::time::sleep(self.1).await;
                r
            })
        }

        fn respond<'a>(
            &'a self,
            conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            self.0.respond(conn)
        }
    }

    /// A UDP relay to `peer` for a dial whose fresh attempt starts while
    /// its first attempt's handshake waits to be confirmed, and comes
    /// through after the confirmation. It sets that order by what it sees
    /// rather than by the clock, so a loaded machine cannot change it:
    /// - The dialler's datagrams beyond its Initials (the first attempt's
    ///   Finished, and its authentication) wait until a fresh attempt's
    ///   first packet reaches the relay, as on a slow link where they wait
    ///   behind what was sent before. Only then can the peer confirm.
    /// - The peer's datagrams wait `down`. Those to a fresh attempt also
    ///   wait until `down` after the dialler has been passed the peer's
    ///   first datagram to the first attempt since it was let through: the
    ///   one with the confirmation.
    ///
    /// Each wait ends after `bound` at most, so a dial that starts no fresh
    /// attempt still finishes, and the test's own check fails. It counts
    /// the attempts that reach the peer, and the datagrams passed on from
    /// the peer to fresh attempts.
    ///
    /// The fixed delays of [`relay`] left the order to the clock: a
    /// datagram of the peer's first answer passed on a few ms late counts
    /// as hearing from it after the handshake, which put the fresh attempt
    /// off until after the confirmation, and none started.
    async fn confirming_relay(
        peer: SocketAddr,
        down: Duration,
        bound: Duration,
    ) -> (SocketAddr, Attempts, tokio::sync::watch::Receiver<u64>) {
        use tokio::time::Instant;
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let attempts = Attempts::default();
        let (answered, answers) = tokio::sync::watch::channel(0u64);
        let answered = Arc::new(answered);
        // When the peer's confirmation of the first attempt reaches the
        // dialler.
        let (confirmed, _) = tokio::sync::watch::channel(None::<Instant>);
        tokio::spawn({
            let (attempts, answered) = (attempts.clone(), answered.clone());
            async move {
                let mut dialler = None;
                // The first attempt's source connection ID.
                let mut first: Option<Vec<u8>> = None;
                // What waits for a fresh attempt; `None` once let through.
                let mut held = Some(Vec::<Vec<u8>>::new());
                // Till when, from the first datagram it held.
                let mut hold_until = None;
                let mut buf = vec![0u8; 65_536];
                loop {
                    let got = tokio::select! {
                        got = socket.recv_from(&mut buf) => got,
                        () = tokio::time::sleep_until(hold_until.unwrap_or_else(Instant::now)),
                            if held.is_some() && hold_until.is_some() => {
                            for data in held.take().unwrap_or_default() {
                                let _ = socket.send_to(&data, peer).await;
                            }
                            continue;
                        }
                    };
                    let Ok((n, from)) = got else { break };
                    let data = buf[..n].to_vec();
                    if from != peer {
                        dialler = Some(from);
                        note_attempt(&data, &attempts);
                        if let Some(cid) = source_cid(&data) {
                            if first.is_none() {
                                first = Some(cid.to_vec());
                            } else if first.as_deref() != Some(cid) {
                                // A fresh attempt: let the first one's
                                // datagrams through, in order.
                                for data in held.take().unwrap_or_default() {
                                    let _ = socket.send_to(&data, peer).await;
                                }
                            }
                        }
                        match &mut held {
                            Some(held) if beyond_initial(&data) => {
                                hold_until.get_or_insert(Instant::now() + bound);
                                held.push(data);
                            }
                            _ => {
                                let _ = socket.send_to(&data, peer).await;
                            }
                        }
                        continue;
                    }
                    let (Some(to), Some(first)) = (dialler, first.as_deref()) else {
                        continue;
                    };
                    let due = Instant::now() + down;
                    let socket = socket.clone();
                    // To a fresh attempt, by the connection ID it chose.
                    // Once the first attempt's handshake is through, the
                    // peer may address it by another one.
                    let to_fresh = destination_cid(&data, first.len())
                        .is_some_and(|cid| cid != first && lock(&attempts).contains(cid));
                    if !to_fresh {
                        if held.is_none() && confirmed.borrow().is_none() {
                            confirmed.send_replace(Some(due));
                        }
                        tokio::spawn(async move {
                            tokio::time::sleep_until(due).await;
                            let _ = socket.send_to(&data, to).await;
                        });
                    } else {
                        let (mut confirmed, answered) = (confirmed.subscribe(), answered.clone());
                        tokio::spawn(async move {
                            let at =
                                tokio::time::timeout(bound, confirmed.wait_for(Option::is_some))
                                    .await
                                    .ok()
                                    .and_then(|c| c.ok().and_then(|c| *c))
                                    .map_or(due, |at| due.max(at + down));
                            tokio::time::sleep_until(at).await;
                            let _ = socket.send_to(&data, to).await;
                            answered.send_modify(|n| *n += 1);
                        });
                    }
                }
            }
        });
        (addr, attempts, answers)
    }

    /// Tester's note on #35: once the peer has confirmed an attempt's
    /// handshake, a fresh attempt that comes through later must not
    /// replace it. The peer may have registered the first already, and
    /// would be left a session this end drops.
    ///
    /// Through a [`confirming_relay`] the attempt's handshake takes 400
    /// ms, and the dial starts a fresh attempt after about 450 ms more,
    /// while the peer has not confirmed it. Only then does the peer
    /// confirm, and the fresh attempt comes through 400 ms after the
    /// confirmation, while this end still finishes authenticating the
    /// first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_confirmed_authentication_is_kept_when_a_fresh_attempt_comes_through() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_addr = socket.local_addr().unwrap();
        let peer = Arc::new(
            Transport::new(
                socket,
                EndpointSettings::new(b"mm1".to_vec()),
                Arc::new(SharedSecretTrust::new(b, mesh, secret)),
                2,
            )
            .unwrap(),
        );
        let admitted = Arc::new(Mutex::new(Vec::new()));
        // How many attempts the peer has finished admitting or refusing.
        let settled = Arc::new(tokio::sync::watch::Sender::new(0usize));
        tokio::spawn({
            let (peer, admitted, settled) = (peer.clone(), admitted.clone(), settled.clone());
            async move {
                while let Some(incoming) = peer.incoming().await {
                    let (peer, admitted, settled) =
                        (peer.clone(), admitted.clone(), settled.clone());
                    tokio::spawn(async move {
                        if let Ok(s) = peer.admit(incoming).await {
                            lock(&admitted).push(s);
                        }
                        settled.send_modify(|n| *n += 1);
                    });
                }
            }
        });
        let (addr, attempts, mut answers) =
            confirming_relay(peer_addr, ms(400), Duration::from_secs(5)).await;
        let dialler = Transport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            EndpointSettings::new(b"mm1".to_vec()),
            Arc::new(SlowFinish(
                SharedSecretTrust::new(a, mesh, secret),
                ms(1500),
            )),
            1,
        )
        .unwrap();
        let mut link = LinkClass::Lan.settings();
        link.initial_rtt = ms(400);
        // Expecting a much slower handshake than the relay's keeps the
        // dial from starting fresh attempts before the first comes
        // through.
        let redial = Redial {
            handshake: Some(ms(2000)),
            min_wait: ms(50),
            max_wait: Duration::from_secs(1),
            give_up: Duration::from_secs(20),
            hold: None,
            stuck_after: None,
        };
        let s = tokio::time::timeout(
            Duration::from_secs(10),
            dialler.dial_with(addr, b, link, Some(redial)),
        )
        .await
        .expect("dial returns")
        .expect("dial succeeds");
        // The relay lets the first attempt's authentication through only
        // once a fresh attempt has reached it.
        assert!(lock(&attempts).len() >= 2, "a fresh attempt started");
        tokio::time::timeout(Duration::from_secs(10), answers.wait_for(|n| *n > 0))
            .await
            .expect("the fresh attempt comes through")
            .unwrap();
        // Once the peer has settled every attempt that reached it, a fresh
        // one it let in is registered; a second's wait more lets a close
        // either end sent arrive through the relay.
        let reached = lock(&attempts).len();
        let mut settled = settled.subscribe();
        tokio::time::timeout(Duration::from_secs(10), settled.wait_for(|n| *n >= reached))
            .await
            .expect("the peer settles every attempt")
            .unwrap();
        tokio::time::sleep(ms(1000)).await;
        let admitted = lock(&admitted);
        assert_eq!(admitted.len(), 1, "the peer registered one session");
        assert!(!s.is_closed() && !admitted[0].is_closed());
    }

    /// Authenticates like [`crate::SharedSecretTrust`], and notes how many
    /// NEW_CONNECTION_ID frames the accepted connection had had from the
    /// dialler when its authentication began.
    #[derive(Debug)]
    struct NotesIds(crate::SharedSecretTrust, Arc<Mutex<Option<u64>>>);

    impl Authenticator for NotesIds {
        fn local_id(&self) -> PeerId {
            self.0.local_id()
        }

        fn initiate<'a>(
            &'a self,
            conn: &'a Connection,
            expected: PeerId,
        ) -> crate::auth::BoxFuture<'a, Result<Authenticated, AuthError>> {
            self.0.initiate(conn, expected)
        }

        fn respond<'a>(
            &'a self,
            conn: &'a Connection,
        ) -> crate::auth::BoxFuture<'a, Result<Responded, AuthError>> {
            *lock(&self.1) = Some(conn.stats().frame_rx.new_connection_id);
            self.0.respond(conn)
        }
    }

    /// Where the long-header packet that starts at `i` in `d` ends, if
    /// it can be read.
    fn long_packet_end(d: &[u8], i: usize) -> Option<usize> {
        fn varint(b: &[u8], at: usize) -> Option<(usize, usize)> {
            let n = 1 << (b.get(at)? >> 6);
            let mut v = u64::from(b[at] & 0x3f);
            for x in b.get(at + 1..at + n)? {
                v = (v << 8) | u64::from(*x);
            }
            Some((usize::try_from(v).ok()?, n))
        }
        // Version, connection IDs, an Initial's token, length.
        let mut j = i + 5;
        j += 1 + usize::from(*d.get(j)?);
        j += 1 + usize::from(*d.get(j)?);
        if (d[i] >> 4) & 0x3 == 0 {
            let (token, n) = varint(d, j)?;
            j += n + token;
        }
        let (len, n) = varint(d, j)?;
        Some(j + n + len).filter(|e| *e <= d.len())
    }

    /// Splits a datagram into its long-header packets and the short-header
    /// (1-RTT) packet that may end it: QUIC lets a sender coalesce them,
    /// and a receiver takes each part as well on its own. A datagram it
    /// cannot read is all long-header part.
    fn split_short(d: &[u8]) -> (&[u8], &[u8]) {
        let mut i = 0;
        while i < d.len() && d[i] & 0x80 != 0 {
            match long_packet_end(d, i) {
                Some(e) => i = e,
                None => return (d, &[]),
            }
        }
        d.split_at(i)
    }

    /// A UDP relay to `peer` that passes the dialler's long-header packets
    /// (Initials, and the Handshake packets that end the handshake) at
    /// once and holds its 1-RTT packets back `hold`, in order, and holds
    /// every datagram from the peer back `down`, in order. The peer thus
    /// finishes the handshake `hold` before it has anything the dialler
    /// sent with or after its Finished, such as its connection IDs; on a
    /// real link that gap comes from packets reordered or sent a moment
    /// apart.
    async fn relay_holding_1rtt(peer: SocketAddr, hold: Duration, down: Duration) -> SocketAddr {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let ordered = |delay: Duration| {
            let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>, SocketAddr)>();
            let socket = socket.clone();
            tokio::spawn(async move {
                while let Some((at, data, to)) = rx.recv().await {
                    tokio::time::sleep_until((at + delay).into()).await;
                    let _ = socket.send_to(&data, to).await;
                }
            });
            tx
        };
        let (up_late, down_late) = (ordered(hold), ordered(down));
        tokio::spawn({
            let socket = socket.clone();
            async move {
                let mut dialler = None;
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let now = Instant::now();
                    if from == peer {
                        if let Some(d) = dialler {
                            let _ = down_late.send((now, buf[..n].to_vec(), d));
                        }
                        continue;
                    }
                    dialler = Some(from);
                    let (long, short) = split_short(&buf[..n]);
                    if !long.is_empty() {
                        let _ = socket.send_to(long, peer).await;
                    }
                    if !short.is_empty() {
                        let _ = up_late.send((now, short.to_vec(), peer));
                    }
                }
            }
        });
        addr
    }

    /// A dialled peer authenticates only once the dialler's connection IDs
    /// are in, so its answer goes out on an ID the dialler still routes
    /// (see `diallers_ids_in`). Here those IDs reach it 10 ms after the
    /// handshake ends, within its wait of an eighth of a 600 ms round trip.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dialled_peer_answers_once_it_has_the_diallers_connection_ids() {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let noted = Arc::new(Mutex::new(None));
        let transport = |auth: Arc<dyn Authenticator>, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                EndpointSettings::new(b"mm1".to_vec()),
                auth,
                seed,
            )
            .unwrap()
        };
        let dialler = transport(Arc::new(SharedSecretTrust::new(a, mesh, secret)), 1);
        let peer = Arc::new(transport(
            Arc::new(NotesIds(
                SharedSecretTrust::new(b, mesh, secret),
                noted.clone(),
            )),
            2,
        ));
        let via = relay_holding_1rtt(peer.local_addr().unwrap(), ms(10), ms(600)).await;
        let admitted = tokio::spawn({
            let peer = peer.clone();
            async move { peer.admit(peer.incoming().await.unwrap()).await }
        });
        tokio::time::timeout(
            Duration::from_secs(10),
            dialler.dial(via, b, LinkClass::Lan.settings()),
        )
        .await
        .expect("dial returns")
        .expect("dial succeeds");
        admitted.await.unwrap().expect("admitted");
        let ids = lock(&noted).expect("authentication began");
        assert!(
            ids > 0,
            "authentication began before the dialler's IDs were in"
        );
    }

    /// What [`relay_losing_finished`] saw: when the peer's confirmation
    /// of the handshake reached the dialler, how many of the dialler's
    /// datagrams it lost, and how many of those carried 1-RTT packets.
    #[derive(Debug, Default)]
    struct LostFinished {
        lost: usize,
        lost_1rtt: usize,
        confirmed: Option<Instant>,
    }

    /// Whether a datagram carries a Handshake packet: the dialler's
    /// Finished, or its ACK of the peer's handshake.
    fn carries_handshake(d: &[u8]) -> bool {
        let mut i = 0;
        while i < d.len() && d[i] & 0x80 != 0 {
            if (d[i] >> 4) & 0x3 == 2 {
                return true;
            }
            match long_packet_end(d, i) {
                Some(e) => i = e,
                None => return false,
            }
        }
        false
    }

    /// A UDP relay to `peer` that holds every datagram back `one_way`, in
    /// order each way, and loses the dialler's first datagram that ends
    /// its handshake (its Finished, sent with the first 1-RTT packets:
    /// connection IDs and the AuthInit) and any other it sends within
    /// 50 ms of it. It notes when the peer's first datagram after the
    /// resent Finished reaches the dialler: the confirmation.
    async fn relay_losing_finished(
        peer: SocketAddr,
        one_way: Duration,
    ) -> (SocketAddr, Arc<Mutex<LostFinished>>) {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(LostFinished::default()));
        let (up, down) = (in_order(socket.clone()), in_order(socket.clone()));
        tokio::spawn({
            let seen = seen.clone();
            async move {
                let mut dialler = None;
                // Until when the dialler's datagrams are lost.
                let mut losing: Option<Instant> = None;
                // When the resent Finished reaches the peer.
                let mut resent: Option<Instant> = None;
                let lose = |data: &[u8]| {
                    let mut seen = lock(&seen);
                    seen.lost += 1;
                    seen.lost_1rtt += usize::from(!split_short(data).1.is_empty());
                };
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = socket.recv_from(&mut buf).await {
                    let now = Instant::now();
                    let data = buf[..n].to_vec();
                    if from == peer {
                        let Some(d) = dialler else { continue };
                        let due = now + one_way;
                        if resent.is_some_and(|r| now >= r) {
                            lock(&seen).confirmed.get_or_insert(due);
                        }
                        let _ = down.send((due.into(), data, d));
                        continue;
                    }
                    dialler = Some(from);
                    let ends_handshake =
                        carries_handshake(&data) || !split_short(&data).1.is_empty();
                    match losing {
                        None if ends_handshake => {
                            losing = Some(now + ms(50));
                            lose(&data);
                            continue;
                        }
                        Some(until) if now < until => {
                            lose(&data);
                            continue;
                        }
                        Some(_) if resent.is_none() && carries_handshake(&data) => {
                            resent = Some(now + one_way);
                        }
                        _ => {}
                    }
                    let _ = up.send(((now + one_way).into(), data, peer));
                }
            }
        });
        (addr, seen)
    }

    /// Signs in over a [`relay_losing_finished`] with `one_way` each way,
    /// and gives how long after the peer's confirmation of the handshake
    /// the sign-in ended, and the round trip.
    async fn sign_in_after_a_lost_finished(one_way: Duration) -> (Duration, Duration) {
        use crate::SharedSecretTrust;
        let (mesh, secret) = ([1; 32], [2; 32]);
        let (a, b) = (PeerId::for_test_name("a"), PeerId::for_test_name("b"));
        let rtt = one_way * 2;
        let mut settings = EndpointSettings::new(b"mm1".to_vec());
        settings.server_link.initial_rtt = rtt;
        let transport = |id, seed| {
            Transport::new(
                std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
                settings.clone(),
                Arc::new(SharedSecretTrust::new(id, mesh, secret)),
                seed,
            )
            .unwrap()
        };
        let (dialler, peer) = (transport(a, 1), Arc::new(transport(b, 2)));
        let (via, seen) = relay_losing_finished(peer.local_addr().unwrap(), one_way).await;
        let admitted = tokio::spawn({
            let peer = peer.clone();
            async move { peer.admit(peer.incoming().await.unwrap()).await }
        });
        let mut link = LinkClass::classify(&LinkEstimate {
            srtt: Some(rtt),
            ..LinkEstimate::default()
        })
        .settings();
        link.initial_rtt = rtt;
        let dialled = tokio::time::timeout(Duration::from_secs(30), dialler.dial(via, b, link))
            .await
            .expect("dial returns");
        let signed_in = Instant::now();
        let seen = std::mem::take(&mut *lock(&seen));
        // The AuthInit went with what was lost, not after it.
        assert!(
            seen.lost_1rtt > 0,
            "the relay lost no 1-RTT packet: {seen:?}"
        );
        let confirmed = seen.confirmed.expect("the handshake was confirmed");
        let after = signed_in.saturating_duration_since(confirmed);
        let dialled = dialled.unwrap_or_else(|e| {
            panic!("dial failed {after:?} after the confirmation: {e}");
        });
        assert_eq!(dialled.peer(), b);
        admitted.await.unwrap().expect("admitted");
        (after, rtt)
    }

    /// Tester's finding on #108: where the datagram with the dialler's
    /// Finished and its AuthInit is lost, the peer throws away any 1-RTT
    /// packet until the resent Finished arrives, and nothing told the
    /// dialler to resend the AuthInit before its application-data probe
    /// timer, about 11 s in on a 1.2 s link. Now the dialler sends one
    /// frame the peer must acknowledge once it confirms the handshake,
    /// and the AuthInit is resent a round trip later: the sign-in ends
    /// two round trips after the confirmation (the resend, and the
    /// peer's answer), not six as before. Half a round trip is left for
    /// a loaded machine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sign_in_lost_with_the_finished_is_resent_once_confirmed() {
        let (after, rtt) = sign_in_after_a_lost_finished(ms(300)).await;
        assert!(
            after <= rtt * 5 / 2,
            "signed in {after:?} after the confirmation, rtt {rtt:?}"
        );
    }

    /// The same over the 1.2 s link of the finding.
    #[cfg(feature = "slow-tests")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sign_in_lost_with_the_finished_on_a_1_2_s_link_is_resent_once_confirmed() {
        let (after, rtt) = sign_in_after_a_lost_finished(ms(600)).await;
        assert!(
            after <= rtt * 5 / 2,
            "signed in {after:?} after the confirmation, rtt {rtt:?}"
        );
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }
}
