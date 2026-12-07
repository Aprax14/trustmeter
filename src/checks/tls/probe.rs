//! TLS handshakes with rustls. First a verifying handshake (to learn
//! whether the chain is trusted and matches the name); if that fails, a
//! second non-verifying handshake to still retrieve the certificate.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::cert::{CertInfo, parse_leaf};

const TIMEOUT: Duration = Duration::from_secs(8);

/// Why the verifying handshake rejected the certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "problem", content = "detail")]
pub enum TrustProblem {
    Expired,
    NotYetValid,
    NameMismatch,
    UnknownIssuer,
    Revoked,
    Other(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct CertProbe {
    pub host: String,
    pub port: u16,
    pub trusted: bool,
    pub problem: Option<TrustProblem>,
    pub leaf: Option<CertInfo>,
}

impl CertProbe {
    pub fn endpoint(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// `None` when nothing speaks TLS on the port.
pub async fn probe(host: &str, port: u16) -> Option<CertProbe> {
    match handshake(host, port, verifying_config()).await {
        Ok(chain) => Some(CertProbe {
            host: host.to_string(),
            port,
            trusted: true,
            problem: None,
            leaf: chain.first().and_then(|c| parse_leaf(c)),
        }),
        Err(HandshakeError::Certificate(problem)) => {
            let chain = handshake(host, port, insecure_config()).await.ok()?;
            Some(CertProbe {
                host: host.to_string(),
                port,
                trusted: false,
                problem: Some(problem),
                leaf: chain.first().and_then(|c| parse_leaf(c)),
            })
        }
        Err(HandshakeError::Unreachable) => None,
    }
}

enum HandshakeError {
    Certificate(TrustProblem),
    Unreachable,
}

async fn handshake(
    host: &str,
    port: u16,
    config: Arc<ClientConfig>,
) -> Result<Vec<CertificateDer<'static>>, HandshakeError> {
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| HandshakeError::Unreachable)?;
    let tcp = timeout(TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| HandshakeError::Unreachable)?
        .map_err(|_| HandshakeError::Unreachable)?;
    let connector = TlsConnector::from(config);
    let tls = match timeout(TIMEOUT, connector.connect(server_name, tcp)).await {
        Err(_) => return Err(HandshakeError::Unreachable),
        Ok(Err(e)) => return Err(classify(&e)),
        Ok(Ok(s)) => s,
    };
    let (_, conn) = tls.get_ref();
    Ok(conn
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.clone().into_owned()).collect())
        .unwrap_or_default())
}

fn classify(err: &std::io::Error) -> HandshakeError {
    let Some(rustls_err) = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    else {
        return HandshakeError::Unreachable;
    };
    match rustls_err {
        rustls::Error::InvalidCertificate(ce) => HandshakeError::Certificate(match ce {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
                TrustProblem::Expired
            }
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                TrustProblem::NotYetValid
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                TrustProblem::NameMismatch
            }
            CertificateError::UnknownIssuer => TrustProblem::UnknownIssuer,
            CertificateError::Revoked => TrustProblem::Revoked,
            other => TrustProblem::Other(format!("{other:?}")),
        }),
        // Not a certificate problem (e.g. no TLS on this port, protocol mismatch).
        _ => HandshakeError::Unreachable,
    }
}

fn verifying_config() -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn insecure_config() -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
            .with_no_client_auth(),
    )
}

/// Accepts any certificate. Used only to *read* certificates that failed
/// verification; never to send data.
#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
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
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}
