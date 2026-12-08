//! The allied-node authenticator for mm-net: [`AlliedAuthenticator`]
//! implements [`mm_net::Authenticator`] with this crate's session check
//! (design §8.3), in place of the test-only `SharedSecretTrust`.
//!
//! The responder reads one frame on the first bidirectional stream, binds
//! it to both TLS exporters, and judges it against the live trust set. It
//! writes nothing until the initiator is found allied. On refusal it
//! returns [`AuthError::Refused`] (every unproved peer alike) or
//! [`AuthError::Status`] (an identified node that is revoked, expired or
//! suspended); mm-net's session then waits its random delay, counts the
//! refusal against the source address and closes with that code.
//!
//! As the dialer it follows §8.4: it presents its whole admission bundle
//! (mode 4) to a peer until it knows that peer holds its NodeCert, and only
//! then its NodeCert's id (mode 1). A peer that refuses a mode-1 AuthInit
//! with 0x10 may simply lack the NodeCert, so the dialer falls back to
//! mode 4 toward it and retries once ([`dial`]).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mm_net::auth::{AuthError, Authenticated, Authenticator, BoxFuture, Responded};
use mm_net::{PeerId, varint};
use quinn::{Connection, RecvStream, SendStream};

use crate::Result;
use crate::auth::{
    Admitted, Creds, DialTarget, EXPORTER_INITIATOR, EXPORTER_RESPONDER, HandshakeKey, Initiator,
    LinkRateFn, MAX_AUTH_FRAME, Mode, Responder, stated_rate, with_stated_rate,
};
use crate::cbor::{self, Value};
use crate::ids::{Kid, MeshId, Oid};
use crate::kit::NodeBootstrap;
use crate::object::{Body, ObjectType, SignedObject, Statement};
use crate::rng::OsRng;
use crate::sig::{Signer, SigningKey};
use crate::trust::{ClockState, TrustSet};

/// This node's clock: milliseconds since the epoch, and how far to trust it.
pub type Clock = Arc<dyn Fn() -> (u64, ClockState) + Send + Sync>;

/// Builds this node's Hello (§8.4) for each handshake. The authenticator
/// calls it while it holds none of its own locks, the trust set's
/// included, so a source may lock what it needs; it must not lock the
/// trust set itself.
pub type HelloSource = Arc<dyn Fn() -> Value + Send + Sync>;

/// Most peers whose last Hello is remembered; past it the map starts over
/// (a Hello is only advice; a session carries its own, [`session_hello`]).
const MAX_PEER_HELLOS: usize = 4096;

/// The Hello the peer sent in `session`'s own handshake (§8.4), as this
/// crate's authenticator kept it on the session: what a decision taken as
/// the session comes up reads, rather than
/// [`AlliedAuthenticator::peer_hello`], which holds whichever handshake
/// with that peer finished last. `None` for a session another
/// authenticator made, or one whose Hello does not decode.
pub fn session_hello(session: &mm_net::Session) -> Option<Value> {
    cbor::decode(session.peer_hello()?, MAX_AUTH_FRAME).ok()
}

/// The system clock, taken as synchronised.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        (ms, ClockState::Synced)
    })
}

/// Proves this node with its certificate and admits only allied nodes.
pub struct AlliedAuthenticator {
    identity: SigningKey,
    handshake: Vec<HandshakeKey>,
    /// This node's admission bundle (NodeCert, its endorsements and the
    /// endorsers' OperatorCerts: the mode-4 credentials) and its NodeCert's
    /// id (the mode-1 credentials).
    creds: RwLock<OwnCreds>,
    /// Peers known to hold this node's current NodeCert: dialled in mode 1.
    holds_cert: Mutex<HashSet<PeerId>>,
    /// The live trust set. Lock order: nothing else of the node's is
    /// asked for while it is held (the Hello is built before it is
    /// taken), and anything that shares it, such as discovery, takes it
    /// before its own locks, never after.
    trust: Arc<RwLock<TrustSet>>,
    clock: Clock,
    /// This node's Hello; an empty map until set.
    hello: RwLock<Option<HelloSource>>,
    /// The Hello each authenticated peer sent in the last handshake with
    /// it to finish (a session keeps its own: [`session_hello`]).
    peer_hellos: Mutex<HashMap<PeerId, Value>>,
    /// The rate at which this node receives from each peer, stated in its
    /// Hello to that peer (key 2, §14.6); none until set.
    link_rate: RwLock<Option<LinkRateSource>>,
}

/// See [`AlliedAuthenticator::set_link_rate`].
pub type LinkRateSource = Arc<LinkRateFn>;

#[derive(Debug)]
struct OwnCreds {
    bundle: Vec<SignedObject>,
    cert: Option<Oid>,
}

impl OwnCreds {
    fn new(me: Kid, mesh: &MeshId, bundle: Vec<SignedObject>) -> Self {
        let cert = bundle
            .iter()
            .filter(|o| o.object_type() == ObjectType::NodeCert)
            .find(|o| {
                matches!(
                    Statement::parse((*o).clone(), Some(mesh)).map(|s| s.body),
                    Ok(Body::NodeCert(n)) if n.node_id() == me
                )
            })
            .map(SignedObject::oid);
        Self { bundle, cert }
    }
}

impl fmt::Debug for AlliedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlliedAuthenticator")
            .field("local", &self.identity.kid())
            .finish_non_exhaustive()
    }
}

impl AlliedAuthenticator {
    /// `bundle` is this node's admission bundle (for a joiner, its kit's
    /// [`crate::kit::JoinKit::bundle`]); its NodeCert for `identity` gives
    /// the mode-1 credentials.
    pub fn new(
        identity: SigningKey,
        handshake: Vec<HandshakeKey>,
        bundle: Vec<SignedObject>,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
    ) -> Self {
        let mesh = trust
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .mesh_id();
        let creds = RwLock::new(OwnCreds::new(identity.kid(), &mesh, bundle));
        Self {
            identity,
            handshake,
            creds,
            holds_cert: Mutex::default(),
            trust,
            clock,
            hello: RwLock::new(None),
            peer_hellos: Mutex::default(),
            link_rate: RwLock::new(None),
        }
    }

    /// Sets what this node's Hello carries (§8.4), such as its newest
    /// discovery-key epoch (key 7, §7.3). Without one the Hello is an
    /// empty map.
    pub fn set_hello(&self, source: HelloSource) {
        *self.hello.write().unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// Sets where the Hello's key 2 comes from (§8.4, §14.6): the rate at
    /// which this node receives from a peer, by its key id, or none. It is
    /// asked while the trust set is locked (as responder), so it must take
    /// none of the locks the trust set's holders take.
    pub fn set_link_rate(&self, source: LinkRateSource) {
        *self
            .link_rate
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    fn link_rate(&self) -> Option<LinkRateSource> {
        self.link_rate
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The Hello `peer` sent in the last handshake with this node to
    /// finish, as initiator (in its AuthInit) or responder (in its
    /// AuthAccept), whichever session that was. Two nodes that dial each
    /// other at once finish two handshakes, and the one finishing last may
    /// be the one whose session is then dropped: for what is decided on a
    /// session, read that session's own Hello ([`session_hello`]).
    pub fn peer_hello(&self, peer: &PeerId) -> Option<Value> {
        self.peer_hellos
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(peer)
            .cloned()
    }

    fn hello(&self) -> Value {
        let source = self
            .hello
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match source {
            Some(f) => f(),
            None => Value::Map(Vec::new()),
        }
    }

    fn note_hello(&self, peer: PeerId, hello: Value) {
        let mut map = self
            .peer_hellos
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_PEER_HELLOS && !map.contains_key(&peer) {
            map.clear();
        }
        map.insert(peer, hello);
    }

    /// From a node's bootstrap file.
    pub fn from_bootstrap(boot: &NodeBootstrap, clock: Clock) -> Result<Self> {
        let mut trust = boot.kit.trust_set()?;
        trust.insert(boot.node_keys.clone())?;
        Ok(Self::new(
            boot.identity(),
            vec![boot.handshake()],
            boot.kit.bundle(),
            Arc::new(RwLock::new(trust)),
            clock,
        ))
    }

    /// The live trust set, shared with whatever gossips mesh state.
    pub fn trust(&self) -> Arc<RwLock<TrustSet>> {
        self.trust.clone()
    }

    /// Records that `peer` holds this node's current NodeCert (its trust
    /// sync shows the `oid`, §9): later dials to it use mode 1.
    pub fn note_cert_held(&self, peer: PeerId) {
        if self.own().cert.is_some() {
            self.holds().insert(peer);
        }
    }

    /// A new bundle, after a renewal: every peer is dialled in mode 4 again
    /// until it is seen to hold the new NodeCert (§8.4).
    pub fn set_bundle(&self, bundle: Vec<SignedObject>) {
        *self.creds.write().unwrap_or_else(PoisonError::into_inner) =
            OwnCreds::new(self.identity.kid(), &self.mesh(), bundle);
        self.holds().clear();
    }

    /// The mode the next dial to `peer` uses (§8.4).
    pub fn mode_toward(&self, peer: &PeerId) -> Mode {
        if self.own().cert.is_some() && self.holds().contains(peer) {
            Mode::NodeToNode
        } else {
            Mode::Joining
        }
    }

    fn own(&self) -> std::sync::RwLockReadGuard<'_, OwnCreds> {
        self.creds.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn holds(&self) -> std::sync::MutexGuard<'_, HashSet<PeerId>> {
        self.holds_cert
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn creds_toward(&self, peer: &PeerId) -> Creds {
        let mode = self.mode_toward(peer);
        let own = self.own();
        match (mode, own.cert) {
            (Mode::NodeToNode, Some(oid)) => Creds::Cert(oid),
            _ => Creds::Bundle(own.bundle.clone()),
        }
    }

    fn mesh(&self) -> MeshId {
        self.trust
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .mesh_id()
    }
}

impl AlliedAuthenticator {
    /// Reads and judges the AuthInit. Stores nothing.
    async fn judge(
        &self,
        recv: &mut RecvStream,
        e_i: &[u8; 32],
        e_r: &[u8; 32],
    ) -> Result<Admitted, AuthError> {
        let init = read_raw_frame(recv, MAX_AUTH_FRAME).await?;
        let (tau, clock) = (self.clock)();
        // The Hello is built before the trust set is locked: its source
        // may take locks of its own (discovery's), and none of them may
        // be asked for while the trust set is held.
        let hello = self.hello();
        let link_rate = self.link_rate();
        let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
        let judged = Responder {
            identity: &self.identity,
            handshake: &self.handshake,
            trust: &trust,
            tau_ms: tau,
            clock,
            hello,
            link_rate: link_rate.as_deref(),
        }
        .respond(&init, e_i, e_r, &mut OsRng);
        drop(trust);
        match judged {
            Ok(a) => {
                if !a.discard.is_empty() {
                    self.trust
                        .write()
                        .unwrap_or_else(PoisonError::into_inner)
                        .discard_waiting(&a.discard);
                }
                Ok(a)
            }
            Err(r) => {
                if !r.store.is_empty() || !r.discard.is_empty() {
                    // Revocations the bundle resolved are kept, with the
                    // certificates that resolved them, even on refusal;
                    // waiting ones it showed can never verify are dropped,
                    // so they cost the next attempt nothing.
                    let mut trust = self.trust.write().unwrap_or_else(PoisonError::into_inner);
                    trust.discard_waiting(&r.discard);
                    trust.absorb_resolved(r.store);
                }
                if r.code == u64::from(mm_net::rpc::close::REFUSED) {
                    Err(refused(r.reason))
                } else {
                    Err(AuthError::Status(r.code as u32))
                }
            }
        }
    }
}

/// A refused peer must learn nothing before the close, not even from its
/// stream ending: dropping a quinn stream would finish it at once, ahead of
/// the session's random wait. Keep both halves open until the connection
/// closes.
fn hold_until_closed(conn: &Connection, send: SendStream, recv: RecvStream) {
    let conn = conn.clone();
    tokio::spawn(async move {
        let _held = (send, recv);
        conn.closed().await;
    });
}

/// The refusal reason after a mode-1 AuthInit was refused with 0x10: the
/// next dial uses mode 4.
pub const RETRY_IN_MODE_4: &str = "refused in mode 1; retry once in mode 4";

fn close_code(conn: &Connection) -> Option<u32> {
    match conn.close_reason() {
        Some(quinn::ConnectionError::ApplicationClosed(c)) => {
            u32::try_from(c.error_code.into_inner()).ok()
        }
        _ => None,
    }
}

/// Dials `addr` through `transport` (whose authenticator is `auth`), and
/// when a mode-1 attempt is refused with 0x10, retries once, at once, in
/// mode 4 (§8.4). The caller's backoff does not count that retry.
pub async fn dial(
    transport: &mm_net::Transport,
    auth: &AlliedAuthenticator,
    addr: std::net::SocketAddr,
    expected: PeerId,
    link: mm_net::LinkSettings,
) -> std::result::Result<mm_net::Session, mm_net::session::DialError> {
    let first = auth.mode_toward(&expected);
    match transport.dial(addr, expected, link).await {
        Err(mm_net::session::DialError::Auth(AuthError::Refused(why)))
            if first == Mode::NodeToNode && why == RETRY_IN_MODE_4 =>
        {
            transport.dial(addr, expected, link).await
        }
        r => r,
    }
}

fn conn_err(e: impl fmt::Display) -> AuthError {
    AuthError::Connection(e.to_string())
}

fn refused(why: &str) -> AuthError {
    AuthError::Refused(why.to_owned())
}

fn exporter(conn: &Connection, label: &[u8], mesh: &MeshId) -> Result<[u8; 32], AuthError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, mesh.as_bytes())
        .map_err(|_| AuthError::Connection("TLS exporter unavailable".into()))?;
    Ok(out)
}

/// One frame (QUIC varint length, then the body) as raw bytes, so the
/// strict decoder and the signatures see exactly what was sent. Nothing is
/// allocated before the length is checked against `max`.
pub async fn read_raw_frame(r: &mut RecvStream, max: usize) -> Result<Vec<u8>, AuthError> {
    let mut head = [0u8; 8];
    r.read_exact(&mut head[..1])
        .await
        .map_err(|_| refused("no frame"))?;
    let n = varint::len_from_first(head[0]);
    if n > 1 {
        r.read_exact(&mut head[1..n])
            .await
            .map_err(|_| refused("truncated frame"))?;
    }
    let (len, _) = varint::decode(&head[..n]).ok_or_else(|| refused("bad frame length"))?;
    if len > max as u64 {
        return Err(refused("frame too large"));
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body)
        .await
        .map_err(|_| refused("truncated frame"))?;
    Ok(body)
}

/// Writes one raw frame.
pub async fn write_raw_frame(w: &mut SendStream, body: &[u8]) -> Result<(), AuthError> {
    let mut out = Vec::with_capacity(body.len() + 8);
    varint::encode(body.len() as u64, &mut out);
    out.extend_from_slice(body);
    w.write_all(&out).await.map_err(conn_err)
}

impl Authenticator for AlliedAuthenticator {
    fn local_id(&self) -> PeerId {
        PeerId(self.identity.kid().0)
    }

    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            let mesh = self.mesh();
            let e_i = exporter(conn, EXPORTER_INITIATOR, &mesh)?;
            let e_r = exporter(conn, EXPORTER_RESPONDER, &mesh)?;
            let (tau, clock) = (self.clock)();
            let target = {
                let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
                DialTarget::from_trust(&trust, &Kid(expected.0), tau, clock)
            }
            .ok_or_else(|| refused("the expected node is not allied here"))?;
            let creds = self.creds_toward(&expected);
            let mode = creds.mode();
            let (bytes, state) = Initiator {
                mesh,
                identity: &self.identity,
                creds,
                target,
                hello: with_stated_rate(
                    self.hello(),
                    self.link_rate().and_then(|f| f(&Kid(expected.0))),
                ),
            }
            .auth_init(&e_i, &mut OsRng)
            .map_err(|e| refused(&e.to_string()))?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(conn_err)?;
            let _ = send.set_priority(mm_net::rpc::prio::AUTH);
            write_raw_frame(&mut send, &bytes).await?;
            let _ = send.finish();
            let accept = match read_raw_frame(&mut recv, MAX_AUTH_FRAME).await {
                Ok(a) => a,
                Err(e) => {
                    // §8.4: any refusal in mode 1 puts this peer back to
                    // mode 4. A 0x10 may mean it lacks this node's NodeCert:
                    // the caller retries once, at once, in mode 4. 0x11 to
                    // 0x13 are never retried in another mode.
                    if mode == Mode::NodeToNode {
                        match close_code(conn) {
                            Some(c) if c == mm_net::rpc::close::REFUSED => {
                                self.holds().remove(&expected);
                                return Err(refused(RETRY_IN_MODE_4));
                            }
                            Some(c)
                                if (mm_net::rpc::close::REVOKED
                                    ..=mm_net::rpc::close::SUSPENDED)
                                    .contains(&c) =>
                            {
                                self.holds().remove(&expected);
                            }
                            _ => {}
                        }
                    }
                    return Err(e);
                }
            };
            mm_net::read_to_fin(recv);
            let accepted = state.finish(&accept, &e_r).map_err(|r| refused(r.reason))?;
            if accepted.responder.0 != expected.0 {
                return Err(refused("responder is not the expected node"));
            }
            if mode == Mode::Joining {
                // The responder stored the bundle when it admitted us (§6.7
                // step 5), so it holds the NodeCert now.
                self.note_cert_held(expected);
            }
            let stated_kbps = stated_rate(&accepted.hello);
            let peer_hello = Some(cbor::encode(&accepted.hello));
            self.note_hello(expected, accepted.hello);
            Ok(Authenticated {
                peer: expected,
                stated_kbps,
                peer_hello,
            })
        })
    }

    fn respond<'a>(&'a self, conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>> {
        Box::pin(async move {
            let mesh = self.mesh();
            let e_i = exporter(conn, EXPORTER_INITIATOR, &mesh)?;
            let e_r = exporter(conn, EXPORTER_RESPONDER, &mesh)?;
            let (mut send, mut recv) = conn.accept_bi().await.map_err(conn_err)?;
            let admitted = match self.judge(&mut recv, &e_i, &e_r).await {
                Ok(a) => a,
                Err(e) => {
                    hold_until_closed(conn, send, recv);
                    return Err(e);
                }
            };
            if !admitted.to_store.is_empty() {
                // Storing the bundle can unlock objects that were waiting
                // for it; judge the peer again before anything is sent.
                let (tau, clock) = (self.clock)();
                let mut trust = self.trust.write().unwrap_or_else(PoisonError::into_inner);
                trust.absorb(admitted.to_store);
                if let Some(code) = trust.judge(tau, clock).node(&admitted.peer).refusal_code() {
                    drop(trust);
                    hold_until_closed(conn, send, recv);
                    return Err(if code == u64::from(mm_net::rpc::close::REFUSED) {
                        refused("not allied once its bundle was stored")
                    } else {
                        AuthError::Status(code as u32)
                    });
                }
            }
            let _ = send.set_priority(mm_net::rpc::prio::AUTH);
            write_raw_frame(&mut send, &admitted.accept).await?;
            let _ = send.finish();
            let peer = PeerId(admitted.peer.0);
            let stated_kbps = stated_rate(&admitted.peer_hello);
            let peer_hello = Some(cbor::encode(&admitted.peer_hello));
            self.note_hello(peer, admitted.peer_hello);
            Ok(Responded {
                peer,
                last: Some(send),
                stated_kbps,
                peer_hello,
            })
        })
    }
}
