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

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use mm_net::auth::{AuthError, Authenticated, Authenticator, BoxFuture};
use mm_net::{PeerId, varint};
use quinn::{Connection, RecvStream, SendStream};

use crate::Result;
use crate::auth::{
    Admitted, Creds, DialTarget, EXPORTER_INITIATOR, EXPORTER_RESPONDER, HandshakeKey, Initiator,
    MAX_AUTH_FRAME, Responder,
};
use crate::cbor::Value;
use crate::ids::{Kid, MeshId};
use crate::kit::NodeBootstrap;
use crate::object::SignedObject;
use crate::rng::OsRng;
use crate::sig::{Signer, SigningKey};
use crate::trust::{ClockState, TrustSet};

/// This node's clock: milliseconds since the epoch, and how far to trust it.
pub type Clock = Arc<dyn Fn() -> (u64, ClockState) + Send + Sync>;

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
    creds: Creds,
    trust: Arc<RwLock<TrustSet>>,
    clock: Clock,
}

impl fmt::Debug for AlliedAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlliedAuthenticator")
            .field("local", &self.identity.kid())
            .finish_non_exhaustive()
    }
}

impl AlliedAuthenticator {
    /// `creds` is what this node presents when it dials: its NodeCert's id
    /// (mode 1) once the mesh knows it, else its admission bundle (mode 4).
    pub fn new(
        identity: SigningKey,
        handshake: Vec<HandshakeKey>,
        creds: Creds,
        trust: Arc<RwLock<TrustSet>>,
        clock: Clock,
    ) -> Self {
        Self {
            identity,
            handshake,
            creds,
            trust,
            clock,
        }
    }

    /// From a node's bootstrap file. A root-endorsed node (a genesis node)
    /// dials in mode 1; any other dials with its kit's bundle in mode 4, which
    /// every allied node can judge without having heard of it.
    pub fn from_bootstrap(boot: &NodeBootstrap, clock: Clock) -> Result<Self> {
        let mut trust = boot.kit.trust_set()?;
        trust.insert(boot.node_keys.clone())?;
        let identity = boot.identity();
        let (tau, state) = clock();
        let root_endorsed = match trust.judge(tau, state).node(&identity.kid()) {
            crate::NodeStatus::Allied(p) => p.root_endorsement.is_some(),
            _ => false,
        };
        let creds = if root_endorsed {
            Creds::Cert(boot.kit.node_cert.oid())
        } else {
            Creds::Bundle(boot.kit.bundle())
        };
        Ok(Self::new(
            identity,
            vec![boot.handshake()],
            creds,
            Arc::new(RwLock::new(trust)),
            clock,
        ))
    }

    /// The live trust set, shared with whatever gossips mesh state.
    pub fn trust(&self) -> Arc<RwLock<TrustSet>> {
        self.trust.clone()
    }

    /// Switches to mode 1, e.g. once this node's NodeCert has spread.
    pub fn present_cert(&mut self, node_cert: &SignedObject) {
        self.creds = Creds::Cert(node_cert.oid());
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
        let trust = self.trust.read().unwrap_or_else(PoisonError::into_inner);
        let judged = Responder {
            identity: &self.identity,
            handshake: &self.handshake,
            trust: &trust,
            tau_ms: tau,
            clock,
            hello: hello(),
        }
        .respond(&init, e_i, e_r, &mut OsRng);
        match judged {
            Ok(a) => Ok(a),
            Err(r) if r.code == u64::from(mm_net::rpc::close::REFUSED) => Err(refused(r.reason)),
            Err(r) => Err(AuthError::Status(r.code as u32)),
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

fn hello() -> Value {
    Value::Map(Vec::new())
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
            let (bytes, state) = Initiator {
                mesh,
                identity: &self.identity,
                creds: self.creds.clone(),
                target,
                hello: hello(),
            }
            .auth_init(&e_i, &mut OsRng)
            .map_err(|e| refused(&e.to_string()))?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(conn_err)?;
            let _ = send.set_priority(mm_net::rpc::prio::AUTH);
            write_raw_frame(&mut send, &bytes).await?;
            let _ = send.finish();
            let accept = read_raw_frame(&mut recv, MAX_AUTH_FRAME).await?;
            let accepted = state.finish(&accept, &e_r).map_err(|r| refused(r.reason))?;
            if accepted.responder.0 != expected.0 {
                return Err(refused("responder is not the expected node"));
            }
            Ok(Authenticated { peer: expected })
        })
    }

    fn respond<'a>(
        &'a self,
        conn: &'a Connection,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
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
                self.trust
                    .write()
                    .unwrap_or_else(PoisonError::into_inner)
                    .absorb(admitted.to_store);
            }
            let _ = send.set_priority(mm_net::rpc::prio::AUTH);
            write_raw_frame(&mut send, &admitted.accept).await?;
            let _ = send.finish();
            Ok(Authenticated {
                peer: PeerId(admitted.peer.0),
            })
        })
    }
}
