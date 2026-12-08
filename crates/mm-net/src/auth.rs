//! Session authentication: the seam where mutual node authentication plugs
//! in (design §8.3).
//!
//! Every connection is authenticated on its first bidirectional stream
//! before any request is served. The [`Authenticator`] trait is that step.
//! The real one (allied-node certificates, HPKE-sealed AuthInit bound to
//! the TLS exporter) arrives with the admission work and replaces
//! [`SharedSecretTrust`], which exists only so the transport and the
//! store-and-forward layer can be built and tested now.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use quinn::{Connection, RecvStream, SendStream};
use sha2::Sha256;

use crate::PeerId;
use crate::cbor::Value;
use crate::frame;
use crate::rng::Rng;

/// A boxed, sendable future, so authenticators can be trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Largest authentication frame accepted.
pub const MAX_AUTH_FRAME: usize = 16 * 1024;

/// TLS exporter labels (design §8.3).
pub const EXPORTER_INITIATOR: &[u8] = b"EXPORTER-MM1-initiator";
pub const EXPORTER_RESPONDER: &[u8] = b"EXPORTER-MM1-responder";

/// Why authentication failed. The responder answers all of these the same
/// way (a generic refusal), except [`AuthError::Status`].
#[derive(Debug)]
pub enum AuthError {
    /// The peer did not prove an acceptable identity.
    Refused(String),
    /// The peer proved a known identity whose status forbids service; the
    /// value is the close code to use (revoked, expired, suspended).
    Status(u32),
    /// The connection failed underneath.
    Connection(String),
    Timeout,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(why) => write!(f, "authentication refused: {why}"),
            Self::Status(code) => write!(f, "peer status forbids service (close {code:#x})"),
            Self::Connection(e) => write!(f, "connection failed during authentication: {e}"),
            Self::Timeout => f.write_str("authentication timed out"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Who the peer proved to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authenticated {
    pub peer: PeerId,
    /// The rate the peer stated in its Hello (key 2 `bw_kbps`, design
    /// §8.4, §14.6): the rate at which it receives from this side.
    pub stated_kbps: Option<u64>,
    /// The Hello the peer sent in this very handshake (design §8.4), as
    /// the CBOR it sent, if the authenticator has one. It goes on the
    /// [`crate::Session`] this handshake makes ([`crate::Session::peer_hello`]),
    /// so what is decided for a session reads its own handshake's Hello,
    /// never that of another handshake with the same peer (two nodes that
    /// dial each other at once finish two).
    pub peer_hello: Option<Vec<u8>>,
}

impl Authenticated {
    /// A peer that stated no rate.
    pub fn new(peer: PeerId) -> Self {
        Self {
            peer,
            stated_kbps: None,
            peer_hello: None,
        }
    }
}

/// What [`Authenticator::respond`] gives back: who the initiator proved
/// to be, and the stream of the responder's last authentication frame
/// (its AuthAccept), already finished.
///
/// The transport keeps `last` until the initiator has acknowledged all of
/// it: only then does the initiator hold the responder's proof and has
/// finished signing in on its end (see
/// [`crate::Session::peer_confirmed`]). On a link that drops, the
/// responder's session can be up while the initiator's sign-in on it
/// never ends. `None` counts as acknowledged at once. The initiator reads
/// that stream to its end ([`read_to_fin`]) rather than drop it, so its
/// STOP_SENDING never overtakes the acknowledgement.
#[derive(Debug)]
pub struct Responded {
    pub peer: PeerId,
    pub last: Option<SendStream>,
    /// The rate the initiator stated in its Hello (key 2 `bw_kbps`,
    /// §8.4, §14.6), as in [`Authenticated::stated_kbps`].
    pub stated_kbps: Option<u64>,
    /// The Hello the initiator sent in this handshake, as in
    /// [`Authenticated::peer_hello`].
    pub peer_hello: Option<Vec<u8>>,
}

impl From<Authenticated> for Responded {
    fn from(a: Authenticated) -> Self {
        Self {
            peer: a.peer,
            last: None,
            stated_kbps: a.stated_kbps,
            peer_hello: a.peer_hello,
        }
    }
}

/// How long [`read_to_fin`] waits for the end of a sign-in stream.
const FIN_WAIT: Duration = Duration::from_secs(30);

/// For an initiator, once it has read the responder's last sign-in frame:
/// reads the stream on to its end in the background, then drops it.
///
/// Dropping a stream before its end sends STOP_SENDING, even when the
/// FIN has already arrived. That can reach the responder before the
/// acknowledgement of its frame, and then the responder never learns
/// that this side got it (see [`Responded`]). The responder finishes the
/// stream right after the frame, so this normally ends at once; it gives
/// up after 30 s, or when the connection closes. Outside a Tokio runtime
/// the stream is dropped.
pub fn read_to_fin(mut recv: RecvStream) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    rt.spawn(async move {
        let _ = tokio::time::timeout(FIN_WAIT, recv.read_to_end(0)).await;
    });
}

/// Proves this node's identity and checks the peer's, over an established
/// QUIC connection, before any request flows.
pub trait Authenticator: Send + Sync + fmt::Debug + 'static {
    /// This node's identity.
    fn local_id(&self) -> PeerId;

    /// As the side that dialled: prove ourselves to `expected` and check
    /// that the responder is `expected`.
    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>>;

    /// As the side that accepted: check the initiator and prove ourselves.
    /// On failure the caller closes the connection with a generic refusal;
    /// nothing must have been sent to the peer before its proof checked.
    /// On success, hand back the finished stream of the last frame sent
    /// (see [`Responded`]).
    fn respond<'a>(&'a self, conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>>;
}

/// TEST ONLY: every node holding the same 32-byte secret trusts every
/// other. It binds both proofs to the TLS exporters so a relayed or
/// spliced connection fails, and it reveals nothing to a peer without the
/// secret: the responder sends nothing until the initiator's proof checks.
///
/// It is not the design's authentication: a shared secret gives no
/// per-node accountability and no revocation. It stands in until the
/// allied-node certificate authenticator replaces it.
#[derive(Clone)]
pub struct SharedSecretTrust {
    local: PeerId,
    mesh_id: [u8; 32],
    secret: [u8; 32],
}

impl fmt::Debug for SharedSecretTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecretTrust")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl SharedSecretTrust {
    pub fn new(local: PeerId, mesh_id: [u8; 32], secret: [u8; 32]) -> Self {
        Self {
            local,
            mesh_id,
            secret,
        }
    }

    fn exporter(&self, conn: &Connection, label: &[u8]) -> Result<[u8; 32], AuthError> {
        let mut out = [0u8; 32];
        conn.export_keying_material(&mut out, label, &self.mesh_id)
            .map_err(|_| AuthError::Connection("TLS exporter unavailable".into()))?;
        Ok(out)
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret).expect("any key size");
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }

    fn check(&self, parts: &[&[u8]], tag: &[u8]) -> bool {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret).expect("any key size");
        for p in parts {
            m.update(p);
        }
        m.verify_slice(tag).is_ok()
    }
}

fn conn_err(e: impl fmt::Display) -> AuthError {
    AuthError::Connection(e.to_string())
}

fn refused(why: &str) -> AuthError {
    AuthError::Refused(why.to_owned())
}

impl Authenticator for SharedSecretTrust {
    fn local_id(&self) -> PeerId {
        self.local
    }

    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            let e_i = self.exporter(conn, EXPORTER_INITIATOR)?;
            let e_r = self.exporter(conn, EXPORTER_RESPONDER)?;
            let mut nonce_i = [0u8; 16];
            Rng::from_entropy().fill(&mut nonce_i);
            let tag = self.mac(&[
                b"MM1-TEST-AUTH-I\0",
                &e_i,
                &self.local.0,
                &expected.0,
                &nonce_i,
            ]);
            let init = Value::map([
                (0, Value::Uint(1)),
                (1, Value::Uint(1)),
                (2, Value::bytes(self.local.0)),
                (3, Value::bytes(expected.0)),
                (4, Value::bytes(nonce_i)),
                (5, Value::bytes(tag)),
            ]);
            let (mut send, mut recv) = conn.open_bi().await.map_err(conn_err)?;
            let _ = send.set_priority(crate::rpc::prio::AUTH);
            frame::write(&mut send, &init).await.map_err(conn_err)?;
            let _ = send.finish();
            let accept = frame::read(&mut recv, MAX_AUTH_FRAME)
                .await
                .map_err(conn_err)?
                .ok_or_else(|| refused("no AuthAccept"))?;
            read_to_fin(recv);
            let responder: [u8; 32] = accept
                .req_array_n(1)
                .map_err(|_| refused("malformed AuthAccept"))?;
            let nonce_r: [u8; 16] = accept
                .req_array_n(2)
                .map_err(|_| refused("malformed AuthAccept"))?;
            let tag_r = accept
                .req_bytes(3)
                .map_err(|_| refused("malformed AuthAccept"))?;
            if responder != expected.0 {
                return Err(refused("responder is not the expected node"));
            }
            if !self.check(
                &[
                    b"MM1-TEST-AUTH-R\0",
                    &e_r,
                    &responder,
                    &self.local.0,
                    &nonce_i,
                    &nonce_r,
                ],
                tag_r,
            ) {
                return Err(refused("responder proof does not verify"));
            }
            Ok(Authenticated::new(expected))
        })
    }

    fn respond<'a>(&'a self, conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>> {
        Box::pin(async move {
            let e_i = self.exporter(conn, EXPORTER_INITIATOR)?;
            let e_r = self.exporter(conn, EXPORTER_RESPONDER)?;
            let (mut send, mut recv) = conn.accept_bi().await.map_err(conn_err)?;
            let init = frame::read(&mut recv, MAX_AUTH_FRAME)
                .await
                .map_err(|_| refused("unreadable AuthInit"))?
                .ok_or_else(|| refused("no AuthInit"))?;
            let malformed = |_| refused("malformed AuthInit");
            if init.req_u64(0).map_err(malformed)? != 1 || init.req_u64(1).map_err(malformed)? != 1
            {
                return Err(refused("unsupported version or mode"));
            }
            let initiator: [u8; 32] = init.req_array_n(2).map_err(malformed)?;
            let responder: [u8; 32] = init.req_array_n(3).map_err(malformed)?;
            let nonce_i: [u8; 16] = init.req_array_n(4).map_err(malformed)?;
            let tag = init.req_bytes(5).map_err(malformed)?;
            if responder != self.local.0 {
                return Err(refused("AuthInit names another responder"));
            }
            if !self.check(
                &[b"MM1-TEST-AUTH-I\0", &e_i, &initiator, &responder, &nonce_i],
                tag,
            ) {
                return Err(refused("initiator proof does not verify"));
            }
            let mut nonce_r = [0u8; 16];
            Rng::from_entropy().fill(&mut nonce_r);
            let tag_r = self.mac(&[
                b"MM1-TEST-AUTH-R\0",
                &e_r,
                &self.local.0,
                &initiator,
                &nonce_i,
                &nonce_r,
            ]);
            let accept = Value::map([
                (0, Value::Uint(1)),
                (1, Value::bytes(self.local.0)),
                (2, Value::bytes(nonce_r)),
                (3, Value::bytes(tag_r)),
            ]);
            let _ = send.set_priority(crate::rpc::prio::AUTH);
            frame::write(&mut send, &accept).await.map_err(conn_err)?;
            let _ = send.finish();
            Ok(Responded {
                peer: PeerId(initiator),
                last: Some(send),
                stated_kbps: None,
                peer_hello: None,
            })
        })
    }
}

/// Authentication must finish within max(minimum, 4 × initial RTT)
/// (design §8.3, `auth_timeout`).
pub fn auth_timeout(minimum: Duration, initial_rtt: Duration) -> Duration {
    minimum.max(initial_rtt * 4)
}
