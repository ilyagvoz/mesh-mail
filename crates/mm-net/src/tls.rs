//! TLS 1.3 inside QUIC (design §8.1).
//!
//! The server presents an ephemeral, self-signed Ed25519 certificate with no
//! identifying fields, made at start and replaced every 24 hours. It proves
//! nothing about identity, and need not: identity is proven after the
//! handshake by the session authenticator (§8.3). The client accepts any
//! such certificate but still checks the TLS 1.3 handshake signature made
//! with it. No client certificate, no SNI, no 0-RTT; session resumption
//! stays on to save certificate bytes on slow links.

use std::fmt;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, ring};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// The server name a client passes to the TLS API. SNI is off, so it never
/// goes on the wire.
pub const SERVER_NAME: &str = "mm1.invalid";

/// Why TLS configuration failed.
#[derive(Debug)]
pub struct TlsError(pub String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tls configuration: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

fn err(e: impl fmt::Display) -> TlsError {
    TlsError(e.to_string())
}

/// The crypto provider: the two TLS 1.3 suites the design names, X25519.
///
/// The design asks for the hybrid X25519MLKEM768 key exchange on LAN and
/// WAN links. The `ring` backend used across this workspace has no ML-KEM,
/// so every class uses X25519 for now; switching the backend to aws-lc-rs
/// adds the hybrid group without other changes.
pub fn provider() -> Arc<CryptoProvider> {
    // rustls marks ring's provider deprecated for lacking post-quantum key
    // exchange (see above); it is otherwise the supported way to get ring's
    // signature verifiers, random source and key loader.
    #[allow(deprecated)]
    let base = ring::default_provider();
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![ring::kx_group::X25519],
        ..base
    })
}

/// A fresh ephemeral certificate and its key.
pub fn ephemeral_certificate() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TlsError>
{
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(err)?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(err)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params.self_signed(&key).map_err(err)?;
    let der = cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((der, key))
}

/// Server-side QUIC crypto with a new ephemeral certificate.
pub fn server_crypto(alpn: &[u8]) -> Result<Arc<QuicServerConfig>, TlsError> {
    server_crypto_multi(&[alpn.to_vec()])
}

/// Server-side QUIC crypto that accepts any of `alpns` (a node serves
/// nodes on one and devices on another).
pub fn server_crypto_multi(alpns: &[Vec<u8>]) -> Result<Arc<QuicServerConfig>, TlsError> {
    let (cert, key) = ephemeral_certificate()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .map_err(err)?;
    tls.alpn_protocols = alpns.to_vec();
    tls.max_early_data_size = 0;
    Ok(Arc::new(QuicServerConfig::try_from(tls).map_err(err)?))
}

/// Client-side QUIC crypto.
pub fn client_crypto(alpn: &[u8]) -> Result<Arc<QuicClientConfig>, TlsError> {
    let provider = provider();
    let verifier = Arc::new(AnyCertificate {
        algorithms: provider.signature_verification_algorithms,
    });
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls.enable_sni = false;
    tls.enable_early_data = false;
    Ok(Arc::new(QuicClientConfig::try_from(tls).map_err(err)?))
}

/// Accepts any certificate, but checks the handshake signature made with
/// it, so the TLS session keys are bound to the certificate's key.
#[derive(Debug)]
struct AnyCertificate {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The application protocol a connection negotiated, if any.
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .protocol
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_build_with_an_ephemeral_certificate() {
        server_crypto(b"mm1").unwrap();
        client_crypto(b"mm1").unwrap();
        let (a, _) = ephemeral_certificate().unwrap();
        let (b, _) = ephemeral_certificate().unwrap();
        assert_ne!(a, b, "a new key every time");
    }
}
