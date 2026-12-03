//! CA pinning for the TLS client (AUTH-003, design/05 §2.3 step 1), on M07f's [`TrustStore`].
//!
//! `config.toml` keeps only the CA's fingerprint, so every command first runs a probe
//! handshake that records the chain the server presents (and sends nothing), takes its root
//! (the last certificate; fortd serves the leaf followed by the Fort CA, owner decision on
//! #109), and checks it against the pin. The real connection then trusts exactly that CA, so
//! trust is never wider than the pin.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use fort_authn::client::{CredentialStore, TrustDecision, TrustStore};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::CliError;

/// How the presented CA is judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `fort login`: trust on first use, `--ca-fingerprint`, `--reset-trust`.
    Login {
        /// `--ca-fingerprint`.
        expected: Option<String>,
        /// `--reset-trust`.
        reset_trust: bool,
    },
    /// Every other command: the CA must match the pin.
    Verify,
}

/// Records the chain and checks only that the handshake is signed by the presented key; the
/// trust decision comes after, against the pin.
#[derive(Debug)]
struct Recorder {
    seen: Mutex<Vec<CertificateDer<'static>>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.clone().into_owned())
            .collect();
        if let Ok(mut seen) = self.seen.lock() {
            *seen = chain;
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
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

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Makes aws-lc-rs the process's rustls provider, for tonic's TLS client. Both rustls
/// providers are in the dependency graph, so rustls cannot pick one by itself; an
/// already-installed provider is kept.
pub(crate) fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// The host part of `host:port` (`[::1]:7443` → `::1`).
pub(crate) fn host_of(server: &str) -> &str {
    let host = server.rsplit_once(':').map_or(server, |(h, _)| h);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

fn unreachable(server: &str) -> CliError {
    CliError::Connect(format!("cannot reach the Fort API at {server}"))
}

/// The chain `server` presents in a TLS handshake. Nothing is sent over the connection.
pub(crate) async fn presented_chain(
    server: &str,
    timeout: Duration,
) -> Result<Vec<CertificateDer<'static>>, CliError> {
    let provider = provider();
    let recorder = Arc::new(Recorder {
        seen: Mutex::new(Vec::new()),
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| CliError::Internal("TLS configuration"))?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host_of(server).to_owned())
        .map_err(|_| CliError::Usage(format!("invalid server address `{server}`")))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let handshake = async {
        let tcp = tokio::net::TcpStream::connect(server)
            .await
            .map_err(|_| unreachable(server))?;
        connector
            .connect(name, tcp)
            .await
            .map_err(|_| CliError::Connect(format!("TLS handshake with {server} failed")))
    };
    let _stream = tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| unreachable(server))??;
    let chain = recorder
        .seen
        .lock()
        .map_err(|_| CliError::Internal("recorder lock poisoned"))?
        .clone();
    Ok(chain)
}

/// The CA of a presented chain: its last certificate. A lone leaf names no CA to pin.
pub(crate) fn ca_of(
    chain: &[CertificateDer<'static>],
) -> Result<CertificateDer<'static>, CliError> {
    match chain {
        [_, .., ca] => Ok(ca.clone()),
        _ => Err(CliError::Connect(
            "the server sent no CA certificate in its TLS chain; it must serve the leaf followed by the Fort CA"
                .to_owned(),
        )),
    }
}

/// The CA `server` presents, judged against the pin of `context`.
pub(crate) async fn pinned_ca(
    store: &CredentialStore,
    context: &str,
    server: &str,
    timeout: Duration,
    mode: &Mode,
) -> Result<(CertificateDer<'static>, TrustDecision), CliError> {
    let ca = ca_of(&presented_chain(server, timeout).await?)?;
    let trust = TrustStore::new(store.clone());
    let decision = match mode {
        Mode::Login {
            expected,
            reset_trust,
        } => trust.decide(context, &ca, expected.as_deref(), *reset_trust)?,
        Mode::Verify => {
            trust.verify_only(context, &ca)?;
            TrustDecision::Trusted
        }
    };
    Ok((ca, decision))
}

/// `der` as a PEM certificate.
pub(crate) fn pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_ca_of_chain() {
        assert_eq!(host_of("127.0.0.1:7443"), "127.0.0.1");
        assert_eq!(host_of("[::1]:7443"), "::1");
        assert_eq!(host_of("fort.example:7443"), "fort.example");
        let a = CertificateDer::from(vec![1u8]);
        let b = CertificateDer::from(vec![2u8]);
        assert!(ca_of(std::slice::from_ref(&a)).is_err());
        assert!(ca_of(&[]).is_err());
        assert_eq!(ca_of(&[a, b.clone()]).ok(), Some(b));
        let p = pem(&[0u8; 100]);
        assert!(p.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(p.lines().all(|l| l.len() <= 64));
    }
}
