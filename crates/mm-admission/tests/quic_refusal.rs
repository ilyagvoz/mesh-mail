//! The session check over real QUIC connections (quinn with rustls, as
//! mm-net uses them): every rogue variant of design §19.3 step 6 is closed
//! with 0x10 and an empty reason before any application data, receives zero
//! bytes on any stream, and leaves nothing stored; the joiner with a valid
//! admission is accepted and then gets data.
//!
//! The wiring here (first frame on the first bidirectional stream, the TLS
//! exporters, the random wait before the close) is what mm-net's
//! `Authenticator` does once it calls this crate.

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use mm_admission::auth::{self, Creds, EXPORTER_INITIATOR, EXPORTER_RESPONDER, MAX_AUTH_FRAME};
use mm_admission::mint::{self, Chain};
use mm_admission::rng::{OsRng, Rng, SeededRng};
use mm_admission::sig::{Signer, SigningKey};
use mm_admission::{MeshId, TrustSet};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use tokio::io::AsyncReadExt;

const ALPN: &[u8] = b"mm1";
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug)]
struct AnyCert(rustls::crypto::WebPkiSupportedAlgorithms);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn server_endpoint() -> quinn::Endpoint {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn client_endpoint() -> quinn::Endpoint {
    let p = provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p.signature_verification_algorithms)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_sni = false;
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    ep
}

fn varint(n: u64, out: &mut Vec<u8>) {
    match n {
        0..=63 => out.push(n as u8),
        64..=16383 => out.extend_from_slice(&((n as u16) | 0x4000).to_be_bytes()),
        _ => out.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes()),
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    varint(body.len() as u64, &mut v);
    v.extend_from_slice(body);
    v
}

async fn read_frame(r: &mut quinn::RecvStream, max: usize) -> Option<Vec<u8>> {
    let first = r.read_u8().await.ok()?;
    let len = match first >> 6 {
        0 => u64::from(first & 0x3f),
        1 => (u64::from(first & 0x3f) << 8) | u64::from(r.read_u8().await.ok()?),
        2 => {
            let mut b = [0u8; 3];
            r.read_exact(&mut b).await.ok()?;
            (u64::from(first & 0x3f) << 24)
                | u64::from(b[0]) << 16
                | u64::from(b[1]) << 8
                | u64::from(b[2])
        }
        _ => return None,
    };
    if len as usize > max {
        return None;
    }
    let mut body = vec![0u8; len as usize];
    r.read_exact(&mut body).await.ok()?;
    Some(body)
}

fn exporters(conn: &quinn::Connection, mesh: &MeshId) -> ([u8; 32], [u8; 32]) {
    let mut e_i = [0u8; 32];
    let mut e_r = [0u8; 32];
    conn.export_keying_material(&mut e_i, EXPORTER_INITIATOR, &mesh.0)
        .unwrap();
    conn.export_keying_material(&mut e_r, EXPORTER_RESPONDER, &mesh.0)
        .unwrap();
    (e_i, e_r)
}

/// The responder side of one connection, as mm-net's authenticator runs it.
async fn serve(
    conn: quinn::Connection,
    m: Arc<Mesh>,
    trust: Arc<Mutex<TrustSet>>,
    log: Arc<Mutex<Vec<u64>>>,
) {
    let (e_i, e_r) = exporters(&conn, &m.mesh);
    let first = tokio::time::timeout(AUTH_TIMEOUT, async {
        let (send, mut recv) = conn.accept_bi().await.ok()?;
        let bytes = read_frame(&mut recv, MAX_AUTH_FRAME).await?;
        Some((send, bytes))
    })
    .await
    .ok()
    .flatten();
    let outcome = match &first {
        None => Err(auth::Refusal {
            code: auth::CLOSE_REFUSED,
            reason: "no AuthInit in time",
            store: Vec::new(),
            discard: Vec::new(),
        }),
        Some((_, bytes)) => {
            let t = trust.lock().unwrap();
            responder(&m, "n2", &t, T0, SYNCED).respond(bytes, &e_i, &e_r, &mut OsRng)
        }
    };
    match outcome {
        Err(refusal) => {
            log.lock().unwrap().push(refusal.code);
            tokio::time::sleep(auth::refusal_delay(&mut OsRng)).await;
            conn.close(quinn::VarInt::from_u64(refusal.code).unwrap(), b"");
        }
        Ok(admitted) => {
            let (mut send, _) = first.unwrap();
            send.write_all(&frame(&admitted.accept)).await.unwrap();
            send.finish().unwrap();
            trust.lock().unwrap().absorb(admitted.to_store);
            // Only now does application data flow.
            let mut uni = conn.open_uni().await.unwrap();
            uni.write_all(b"mesh state").await.unwrap();
            uni.finish().unwrap();
            let _ = conn.closed().await;
        }
    }
}

#[derive(Debug)]
struct Seen {
    close_code: Option<u64>,
    close_reason_len: usize,
    app_bytes: usize,
    elapsed: Duration,
}

/// Dials, sends `auth_init` (or nothing), and records what came back.
async fn dial(
    addr: SocketAddr,
    m: &Mesh,
    make: impl FnOnce(&[u8; 32], &[u8; 32]) -> Option<Vec<u8>>,
) -> Seen {
    let ep = client_endpoint();
    let conn = ep.connect(addr, "mm1.invalid").unwrap().await.unwrap();
    let (e_i, e_r) = exporters(&conn, &m.mesh);
    let start = Instant::now();
    let mut app_bytes = 0;
    if let Some(init) = make(&e_i, &e_r) {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&frame(&init)).await.unwrap();
        let _ = send.finish();
        let mut buf = Vec::new();
        if (&mut recv)
            .take(1 << 20)
            .read_to_end(&mut buf)
            .await
            .is_ok()
        {
            app_bytes += buf.len();
        }
        if !buf.is_empty() {
            // Accepted: read the data stream the responder opens next.
            if let Ok(Ok(mut uni)) =
                tokio::time::timeout(Duration::from_secs(2), conn.accept_uni()).await
            {
                let mut d = Vec::new();
                let _ = (&mut uni).take(1 << 20).read_to_end(&mut d).await;
                app_bytes += d.len();
            }
            conn.close(0u32.into(), b"");
        }
    } else {
        // Silent: also try to receive anything at all.
        if let Ok(Ok(mut uni)) = tokio::time::timeout(AUTH_TIMEOUT * 2, conn.accept_uni()).await {
            let mut d = Vec::new();
            let _ = (&mut uni).take(1 << 20).read_to_end(&mut d).await;
            app_bytes += d.len();
        }
    }
    let reason = conn.closed().await;
    let (close_code, close_reason_len) = match reason {
        quinn::ConnectionError::ApplicationClosed(c) => {
            (Some(c.error_code.into_inner()), c.reason.len())
        }
        // We closed it ourselves after being accepted.
        quinn::ConnectionError::LocallyClosed => (Some(0), 0),
        _ => (None, 0),
    };
    Seen {
        close_code,
        close_reason_len,
        app_bytes,
        elapsed: start.elapsed(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rogues_are_closed_with_0x10_and_receive_nothing_over_quic() {
    let mut m = Mesh::new(61);
    // Rogue (b)'s credentials: a NodeCert from an uncertified operator,
    // endorsed by random keys.
    let mut rng = SeededRng::new(610);
    let rogue_b = SigningKey::generate(&mut rng);
    let cert_b = m.cert_for(&rogue_b, "rb", "op4", (T0 - DAY, T0 + DAY), hlc(T0 - DAY));
    let mut bundle_b = vec![cert_b.clone()];
    for _ in 0..2 {
        let k = SigningKey::generate(&mut rng);
        bundle_b
            .push(mint::endorse(&k, &mut Chain::new(), m.mesh, &cert_b, 7, hlc(T0 - DAY)).unwrap());
    }
    let m = Arc::new(m);
    let trust = Arc::new(Mutex::new(m.genesis_trust()));
    let stored_before = trust.lock().unwrap().len();
    let log = Arc::new(Mutex::new(Vec::new()));

    let server = server_endpoint();
    let addr = server.local_addr().unwrap();
    {
        let (m, trust, log) = (m.clone(), trust.clone(), log.clone());
        tokio::spawn(async move {
            while let Some(inc) = server.accept().await {
                let (m, trust, log) = (m.clone(), trust.clone(), log.clone());
                tokio::spawn(async move {
                    if let Ok(conn) = inc.await {
                        serve(conn, m, trust, log).await;
                    }
                });
            }
        });
    }

    let kit = m.kit_for("n4", &["n2"]);
    let target = m.raw_target("n2");
    let rogue_key = SigningKey::generate(&mut SeededRng::new(611));
    let seal = |key: &dyn Signer, creds: Creds, e_i: &[u8; 32]| {
        initiator(&m, key, creds, target.clone())
            .auth_init(e_i, &mut OsRng)
            .unwrap()
            .0
    };

    let mut garbage = vec![0u8; 400];
    OsRng.fill(&mut garbage);
    let rogues: Vec<(&str, Seen)> = vec![
        ("silent, no certificate", dial(addr, &m, |_, _| None).await),
        (
            "(a) no certificate, random bytes",
            dial(addr, &m, |_, _| Some(garbage.clone())).await,
        ),
        (
            "(a) no certificate, sealed empty bundle",
            dial(addr, &m, |e_i, _| {
                Some(seal(&rogue_key, Creds::Bundle(vec![]), e_i))
            })
            .await,
        ),
        (
            "(b) uncertified operator, random endorsers",
            dial(addr, &m, |e_i, _| {
                Some(seal(&rogue_b, Creds::Bundle(bundle_b.clone()), e_i))
            })
            .await,
        ),
        (
            "(c)/(d) n4's kit, own key",
            dial(addr, &m, |e_i, _| {
                Some(seal(&rogue_key, Creds::Bundle(kit.bundle()), e_i))
            })
            .await,
        ),
        (
            "(c) n4's cert by id, own key",
            dial(addr, &m, |e_i, _| {
                Some(seal(&rogue_key, Creds::Cert(m.nodes["n4"].cert.oid()), e_i))
            })
            .await,
        ),
    ];
    for (what, seen) in &rogues {
        assert_eq!(seen.close_code, Some(0x10), "{what}: {seen:?}");
        assert_eq!(seen.close_reason_len, 0, "{what}: empty reason");
        assert_eq!(seen.app_bytes, 0, "{what}: received nothing");
        assert!(
            seen.elapsed >= Duration::from_millis(190),
            "{what}: refusal is not instant"
        );
    }
    assert_eq!(
        trust.lock().unwrap().len(),
        stored_before,
        "nothing stored from any rogue"
    );
    assert_eq!(log.lock().unwrap().len(), rogues.len());

    // The joiner with a valid admission gets in and receives data.
    let n4 = &m.nodes["n4"];
    let joiner = dial(addr, &m, |e_i, _| {
        Some(seal(&n4.key, Creds::Bundle(kit.bundle()), e_i))
    })
    .await;
    assert!(joiner.app_bytes > 10, "AuthAccept and data: {joiner:?}");
    assert_eq!(joiner.close_code, Some(0), "closed by the joiner itself");
    let t = trust.lock().unwrap();
    assert!(
        t.judge(T0, SYNCED).node(&n4.key.kid()).is_allied(),
        "n2 stored the joiner's bundle"
    );
}
