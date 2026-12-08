//! Device sessions (design §8.3 for devices): a device dials its home node
//! on [`mm_net::DEVICE_ALPN`] and proves its DeviceCert key over the TLS
//! exporter; the node answers with its identity key over the same
//! exporter, so each side knows the other and the session is bound to this
//! connection.
//!
//! The first frame also carries the device's DeviceCert and its mailbox's
//! KeyBundle, both signed by the user's identity key: a node that hosts the
//! account stores them (enrolment, op 35, folded into the handshake).
//!
//! AuthDevice `{0: 1, 1: device_cert, 2: key_bundle/null, 3: sig}`, with
//! `sig = Ed25519(device, "MM1-DEVICE-AUTH\0" ‖ E ‖ node_id)`;
//! AuthNode `{0: 1, 1: node_pk, 2: sig}`, with
//! `sig = Ed25519(node, "MM1-NODE-AUTH\0" ‖ E ‖ device_id)`;
//! `E` = the TLS exporter `"EXPORTER-MM1-device"`, context the mesh id.

use std::fmt;
use std::sync::Arc;

use mm_core::ids::{Kid, MeshId};
use mm_core::object::SignedObject;
use mm_core::params::Limits;
use mm_core::types::DeviceCert;
use mm_crypto::sig::{PublicKey, Signer, SigningKey};
use mm_net::auth::{AuthError, Authenticated, Authenticator, BoxFuture, MAX_AUTH_FRAME, Responded};
use mm_net::cbor::Value;
use mm_net::{PeerId, frame};
use quinn::Connection;

use crate::proto::{bytes_at, fixed_at, opt_bytes_at};

const EXPORTER_DEVICE: &[u8] = b"EXPORTER-MM1-device";
const DEVICE_LABEL: &[u8] = b"MM1-DEVICE-AUTH\0";
const NODE_LABEL: &[u8] = b"MM1-NODE-AUTH\0";

fn exporter(conn: &Connection, mesh: &MeshId) -> Result<[u8; 32], AuthError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, EXPORTER_DEVICE, &mesh.0)
        .map_err(|_| AuthError::Connection("TLS exporter unavailable".into()))?;
    Ok(out)
}

fn conn_err(e: impl fmt::Display) -> AuthError {
    AuthError::Connection(e.to_string())
}

fn refused(why: &str) -> AuthError {
    AuthError::Refused(why.to_owned())
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The device side of the handshake.
pub struct DeviceAuth {
    mesh: MeshId,
    device: SigningKey,
    device_cert: SignedObject,
    key_bundle: Option<SignedObject>,
}

impl fmt::Debug for DeviceAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuth")
            .field("device", &self.device.kid())
            .finish_non_exhaustive()
    }
}

impl DeviceAuth {
    pub fn new(
        mesh: MeshId,
        device: SigningKey,
        device_cert: SignedObject,
        key_bundle: Option<SignedObject>,
    ) -> Self {
        Self {
            mesh,
            device,
            device_cert,
            key_bundle,
        }
    }
}

impl Authenticator for DeviceAuth {
    fn local_id(&self) -> PeerId {
        PeerId(self.device.kid().0)
    }

    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        Box::pin(async move {
            let e = exporter(conn, &self.mesh)?;
            let me = self.device.kid();
            let sig = self
                .device
                .sign_bytes(&concat(&[DEVICE_LABEL, &e, &expected.0]));
            let hello = Value::map([
                (0, Value::Uint(1)),
                (1, Value::bytes(self.device_cert.to_bytes())),
                (
                    2,
                    self.key_bundle
                        .as_ref()
                        .map_or(Value::Null, |b| Value::bytes(b.to_bytes())),
                ),
                (3, Value::bytes(sig)),
            ]);
            let (mut send, mut recv) = conn.open_bi().await.map_err(conn_err)?;
            let _ = send.set_priority(mm_net::rpc::prio::AUTH);
            frame::write(&mut send, &hello).await.map_err(conn_err)?;
            let _ = send.finish();
            let answer = frame::read(&mut recv, MAX_AUTH_FRAME)
                .await
                .map_err(conn_err)?
                .ok_or_else(|| refused("no AuthNode"))?;
            mm_net::read_to_fin(recv);
            let node_pk: [u8; 32] =
                fixed_at(&answer, 1, "node key").map_err(|_| refused("malformed AuthNode"))?;
            let sig: [u8; 64] =
                fixed_at(&answer, 2, "node sig").map_err(|_| refused("malformed AuthNode"))?;
            let pk = PublicKey::from_bytes(&node_pk).map_err(|_| refused("bad node key"))?;
            if pk.kid().0 != expected.0 {
                return Err(refused("the node is not the expected one"));
            }
            pk.verify(&concat(&[NODE_LABEL, &e, &me.0]), &sig)
                .map_err(|_| refused("node proof does not verify"))?;
            Ok(Authenticated::new(expected))
        })
    }

    fn respond<'a>(&'a self, _conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>> {
        Box::pin(async { Err(refused("devices accept no sessions")) })
    }
}

/// What a node checks of an enrolling device.
pub trait DeviceGate: Send + Sync + 'static {
    /// Checks a DeviceCert against an account this node hosts, and returns
    /// the device's key. Writes nothing: the device has not yet proved
    /// that it holds the key. Any error refuses the session.
    fn device_key(&self, device_cert: &SignedObject) -> Result<PublicKey, String>;

    /// Checks the DeviceCert (and KeyBundle, if sent) as
    /// [`device_key`](Self::device_key) does, stores them, and returns the
    /// device's key. Called only once the device has proved its key over
    /// this connection. Any error refuses the session.
    fn admit_device(
        &self,
        device_cert: &SignedObject,
        key_bundle: Option<&SignedObject>,
    ) -> Result<PublicKey, String>;
}

/// Admits a device whose AuthDevice carried `cert`, `bundle` and `sig`
/// over exporter `e` for node `node`: the certificate is checked, then the
/// proof, and only then does the gate store anything. A peer that replays
/// someone else's certificate without its key changes nothing here.
fn admit(
    gate: &dyn DeviceGate,
    cert: &SignedObject,
    bundle: Option<&SignedObject>,
    sig: &[u8; 64],
    e: &[u8; 32],
    node: &Kid,
) -> Result<PublicKey, AuthError> {
    let device_pk = gate.device_key(cert).map_err(|why| refused(&why))?;
    device_pk
        .verify(&concat(&[DEVICE_LABEL, e, &node.0]), sig)
        .map_err(|_| refused("device proof does not verify"))?;
    let admitted = gate
        .admit_device(cert, bundle)
        .map_err(|why| refused(&why))?;
    if admitted.kid() != device_pk.kid() {
        return Err(refused("the device key changed during admission"));
    }
    Ok(device_pk)
}

/// The node's authenticator: neighbour nodes through `nodes`, devices
/// (connections on [`mm_net::DEVICE_ALPN`]) through `gate`.
pub struct DualAuth {
    nodes: Arc<dyn Authenticator>,
    gate: Arc<dyn DeviceGate>,
    identity: SigningKey,
    mesh: MeshId,
    limits: Limits,
}

impl fmt::Debug for DualAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualAuth")
            .field("nodes", &self.nodes)
            .finish_non_exhaustive()
    }
}

impl DualAuth {
    pub fn new(
        nodes: Arc<dyn Authenticator>,
        gate: Arc<dyn DeviceGate>,
        identity: SigningKey,
        mesh: MeshId,
    ) -> Self {
        Self {
            nodes,
            gate,
            identity,
            mesh,
            limits: Limits::default(),
        }
    }

    async fn respond_device(&self, conn: &Connection) -> Result<Responded, AuthError> {
        let e = exporter(conn, &self.mesh)?;
        let (mut send, mut recv) = conn.accept_bi().await.map_err(conn_err)?;
        let hello = frame::read(&mut recv, MAX_AUTH_FRAME)
            .await
            .map_err(|_| refused("unreadable AuthDevice"))?
            .ok_or_else(|| refused("no AuthDevice"))?;
        let bad = |_| refused("malformed AuthDevice");
        let cert = bytes_at(&hello, 1, "device cert").map_err(bad)?;
        let cert = SignedObject::decode(&cert, &self.limits).map_err(|_| refused("device cert"))?;
        let bundle = match opt_bytes_at(&hello, 2) {
            Some(b) => {
                Some(SignedObject::decode(&b, &self.limits).map_err(|_| refused("key bundle"))?)
            }
            None => None,
        };
        let sig: [u8; 64] = fixed_at(&hello, 3, "sig").map_err(bad)?;
        let device_pk = admit(
            self.gate.as_ref(),
            &cert,
            bundle.as_ref(),
            &sig,
            &e,
            &self.identity.kid(),
        )?;
        let device_id: Kid = device_pk.kid();
        let node_sig = self
            .identity
            .sign_bytes(&concat(&[NODE_LABEL, &e, &device_id.0]));
        let answer = Value::map([
            (0, Value::Uint(1)),
            (1, Value::bytes(self.identity.public_key().to_bytes())),
            (2, Value::bytes(node_sig)),
        ]);
        let _ = send.set_priority(mm_net::rpc::prio::AUTH);
        frame::write(&mut send, &answer).await.map_err(conn_err)?;
        let _ = send.finish();
        Ok(Responded {
            peer: PeerId(device_id.0),
            last: Some(send),
            stated_kbps: None,
            peer_hello: None,
        })
    }
}

impl Authenticator for DualAuth {
    fn local_id(&self) -> PeerId {
        self.nodes.local_id()
    }

    fn initiate<'a>(
        &'a self,
        conn: &'a Connection,
        expected: PeerId,
    ) -> BoxFuture<'a, Result<Authenticated, AuthError>> {
        self.nodes.initiate(conn, expected)
    }

    fn respond<'a>(&'a self, conn: &'a Connection) -> BoxFuture<'a, Result<Responded, AuthError>> {
        if mm_net::tls::negotiated_alpn(conn).as_deref() == Some(mm_net::DEVICE_ALPN) {
            Box::pin(self.respond_device(conn))
        } else {
            self.nodes.respond(conn)
        }
    }
}

/// The device key a DeviceCert names, if it parses.
pub fn device_key(cert: &SignedObject, limits: &Limits) -> Option<PublicKey> {
    let st = cert.parse::<DeviceCert>(limits).ok()?;
    PublicKey::from_bytes(&st.body.device_pk).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use mm_core::ids::MailboxId;
    use mm_core::object::{Seq, Statement};
    use mm_crypto::sig;

    use super::*;

    /// A gate that admits any DeviceCert and records what it stored.
    #[derive(Default)]
    struct Recording {
        stored: Mutex<Vec<Vec<u8>>>,
    }

    impl DeviceGate for Recording {
        fn device_key(&self, cert: &SignedObject) -> Result<PublicKey, String> {
            device_key(cert, &Limits::default()).ok_or_else(|| "no key".into())
        }

        fn admit_device(
            &self,
            cert: &SignedObject,
            _bundle: Option<&SignedObject>,
        ) -> Result<PublicKey, String> {
            self.stored.lock().unwrap().push(cert.to_bytes());
            self.device_key(cert)
        }
    }

    fn cert(mesh: &MeshId, device: &SigningKey) -> SignedObject {
        let uik = SigningKey::from_seed(&[7; 32]);
        let body = DeviceCert {
            device_pk: device.public_key().to_bytes(),
            kem_pk: vec![9; 32],
            name: "laptop".into(),
            primary: true,
            not_before: 0,
            not_after: u64::MAX / 2,
            mailbox: MailboxId([3; 16]),
            suite: 1,
        };
        sig::sign(
            &uik,
            &Statement::new(*mesh, uik.kid(), 1 << 16, Seq::None, body),
        )
        .unwrap()
    }

    /// Finding 2 of the review of #26: a peer that presents a device's
    /// certificate without its key is refused before anything is stored.
    #[test]
    fn a_failed_proof_stores_nothing() {
        let mesh = MeshId([1; 32]);
        let device = SigningKey::from_seed(&[2; 32]);
        let node = Kid([4; 32]);
        let e = [5u8; 32];
        let cert = cert(&mesh, &device);
        let gate = Recording::default();

        let forger = SigningKey::from_seed(&[6; 32]);
        let forged: [u8; 64] = forger.sign_bytes(&concat(&[DEVICE_LABEL, &e, &node.0]));
        assert!(admit(&gate, &cert, None, &forged, &e, &node).is_err());
        // Signed over another connection's exporter: a replay.
        let replayed: [u8; 64] = device.sign_bytes(&concat(&[DEVICE_LABEL, &[0; 32], &node.0]));
        assert!(admit(&gate, &cert, None, &replayed, &e, &node).is_err());
        assert!(
            gate.stored.lock().unwrap().is_empty(),
            "stored before the proof"
        );

        let good: [u8; 64] = device.sign_bytes(&concat(&[DEVICE_LABEL, &e, &node.0]));
        let pk = admit(&gate, &cert, None, &good, &e, &node).unwrap();
        assert_eq!(pk.kid(), device.kid());
        assert_eq!(*gate.stored.lock().unwrap(), vec![cert.to_bytes()]);
    }

    /// A gate whose stored key is not the one the device proved (its
    /// certificate replaced between the check and the store, say).
    struct Swapping(SigningKey);

    impl DeviceGate for Swapping {
        fn device_key(&self, cert: &SignedObject) -> Result<PublicKey, String> {
            device_key(cert, &Limits::default()).ok_or_else(|| "no key".into())
        }

        fn admit_device(
            &self,
            _cert: &SignedObject,
            _bundle: Option<&SignedObject>,
        ) -> Result<PublicKey, String> {
            Ok(self.0.public_key())
        }
    }

    /// The review of #37: a session is admitted only as the key it proved.
    /// If the gate admits another key, the session is refused.
    #[test]
    fn a_changed_device_key_is_refused() {
        let mesh = MeshId([1; 32]);
        let device = SigningKey::from_seed(&[2; 32]);
        let node = Kid([4; 32]);
        let e = [5u8; 32];
        let cert = cert(&mesh, &device);
        let good: [u8; 64] = device.sign_bytes(&concat(&[DEVICE_LABEL, &e, &node.0]));

        let same = Swapping(SigningKey::from_seed(&[2; 32]));
        assert_eq!(
            admit(&same, &cert, None, &good, &e, &node).unwrap().kid(),
            device.kid()
        );
        let other = Swapping(SigningKey::from_seed(&[8; 32]));
        assert!(
            matches!(
                admit(&other, &cert, None, &good, &e, &node),
                Err(AuthError::Refused(_))
            ),
            "admitted though the gate stored another key"
        );
    }
}
