//! The TLS connection to fortd, trusting only the pinned CA (design/09 §2.2, AUTH-003).
//!
//! The CLI keeps only the CA's fingerprint, so a probe handshake (which sends nothing) records
//! the chain fortd presents, leaf then Fort CA (owner decision on #109), and checks the CA
//! against the pin in `config.toml` (`TrustStore::verify_only`, never re-pinned). The channel
//! then trusts exactly that CA, with the hostname checked.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use fort_authn::client::TrustStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

use crate::McpError;
use crate::auth::map_authn;
use crate::client::ClientError;

/// `host:port` or `[v6]:port`; anything else (a scheme, a path, `unix:`) is refused, so the
/// server never dials a socket file such as the admin socket.
pub(crate) fn parse_server(s: &str) -> Result<(String, u16), McpError> {
    let bad = || McpError::Config {
        key: "server",
        why: "must be host:port",
    };
    let (host, port) = match s.strip_prefix('[') {
        Some(rest) => rest.split_once("]:").ok_or_else(bad)?,
        None => s.rsplit_once(':').ok_or_else(bad)?,
    };
    let host_ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        && (s.starts_with('[') || !host.contains(':'));
    let port: u16 = port.parse().map_err(|_| bad())?;
    if !host_ok || port == 0 {
        return Err(bad());
    }
    Ok((host.to_owned(), port))
}

/// Records the presented chain; checks only that the handshake is signed by the presented key.
/// Trust is decided afterwards, against the pin.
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
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = chain;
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

/// The chain `host:port` presents, from a handshake that sends no application data.
async fn probe(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Vec<CertificateDer<'static>>, ClientError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let recorder = Arc::new(Recorder {
        seen: Mutex::new(Vec::new()),
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ClientError::Unavailable)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|_| ClientError::Unavailable)?;
    let handshake = async {
        let tcp = TcpStream::connect((host, port)).await?;
        TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    };
    match tokio::time::timeout(timeout, handshake).await {
        Ok(Ok(_stream)) => {}
        _ => return Err(ClientError::Unavailable),
    }
    let chain = std::mem::take(&mut *recorder.seen.lock().unwrap_or_else(PoisonError::into_inner));
    Ok(chain)
}

/// One lazily built channel to fortd that trusts only the pinned CA.
pub(crate) struct PinnedChannel {
    host: String,
    port: u16,
    timeout: Duration,
    context: String,
    trust: TrustStore,
    inner: tokio::sync::Mutex<Option<Channel>>,
}

impl PinnedChannel {
    pub(crate) fn new(
        server: &str,
        timeout: Duration,
        context: String,
        trust: TrustStore,
    ) -> Result<Self, McpError> {
        let (host, port) = parse_server(server)?;
        Ok(Self {
            host,
            port,
            timeout,
            context,
            trust,
            inner: tokio::sync::Mutex::new(None),
        })
    }

    /// The channel, built on first use (and after a failure); errors are not cached.
    pub(crate) async fn get(&self) -> Result<Channel, ClientError> {
        let mut slot = self.inner.lock().await;
        if let Some(c) = slot.as_ref() {
            return Ok(c.clone());
        }
        let ca = self.pinned_ca().await?;
        // tonic builds its TLS config from the process default; with both rustls backends in
        // the build there is none, and it would panic. Already installed is fine.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(ca)
        );
        let uri_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(pem))
            .domain_name(self.host.clone());
        let channel = Endpoint::from_shared(format!("https://{uri_host}:{}", self.port))
            .and_then(|e| e.tls_config(tls))
            .map_err(|_| ClientError::Unavailable)?
            .connect_timeout(self.timeout)
            .timeout(self.timeout)
            .connect_lazy();
        *slot = Some(channel.clone());
        Ok(channel)
    }

    /// After a transport failure: drops the channel and re-probes, so a changed CA is reported
    /// as such.
    pub(crate) async fn classify(&self) -> ClientError {
        *self.inner.lock().await = None;
        match self.pinned_ca().await {
            Ok(_) => ClientError::Unavailable,
            Err(e) => e,
        }
    }

    async fn pinned_ca(&self) -> Result<Vec<u8>, ClientError> {
        let chain = probe(&self.host, self.port, self.timeout).await?;
        let ca = chain.last().ok_or(ClientError::Unavailable)?;
        self.trust
            .verify_only(&self.context, ca)
            .map_err(|e| map_authn(&e))?;
        Ok(ca.to_vec())
    }
}
