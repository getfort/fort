//! `FakeJwksServer`: a small TLS gateway serving `/.well-known/jwks.json` for the gate's JWKS
//! cross-check tests (design/02 §2.4; SPA-339, SPA-467). Streams are in memory through
//! [`Dial`], so a stalled or slow gateway runs on a paused clock, and a loopback listener serves
//! the real TCP path.
//!
//! [`FakeJwksServer::new`] makes its own CA and signs the good leaf for [`SERVER_NAME`], a leaf
//! that leaves the name out and, from a second CA, a wrong-CA leaf. [`FakeJwksServer::with_identity`]
//! serves a fake gateway's own server certificate instead, so the check and the gateway's gRPC
//! share one CA and one name.

use std::fmt::Display;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use fort_openshell::fake_server::FakeCerts;
use fort_openshell::middleware::{Dial, Dialing, Duplex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{ServerConfig, crypto};

/// The name [`FakeJwksServer::new`]'s good certificate is for, and the check verifies.
pub const SERVER_NAME: &str = "gateway.test";
/// A JWKS URL for tests that dial in memory (the host is dialled only over TCP).
pub const URL: &str = "https://127.0.0.1:17670/.well-known/jwks.json";

/// Why a fake JWKS server could not be built or read a key file.
#[derive(Debug, thiserror::Error)]
pub enum FakeJwksError {
    /// A certificate or TLS configuration could not be made.
    #[error("fake JWKS server TLS: {0}")]
    Tls(String),
    /// A socket or file failed.
    #[error("fake JWKS server: {0}")]
    Io(#[from] io::Error),
    /// A PEM file was not what was expected.
    #[error("fake JWKS server PEM: {0}")]
    Pem(String),
}

fn tls_err(e: impl Display) -> FakeJwksError {
    FakeJwksError::Tls(e.to_string())
}

fn pem_err(e: impl Display) -> FakeJwksError {
    FakeJwksError::Pem(e.to_string())
}

/// What the gateway does with the next connection.
#[derive(Clone, Debug)]
pub enum Mode {
    /// 200 with this body.
    Serve(String),
    /// This status, no body.
    Status(u16),
    /// 302 to another path.
    Redirect,
    /// 200 with a body over the check's 64 KiB cap.
    Oversize,
    /// Accepts the connection and never answers the TLS handshake.
    StallHandshake,
    /// Completes TLS, sends headers and part of the body, then stalls.
    StallBody,
    /// Delays the handshake and then the headers, sends part of the body and stalls.
    SlowStages {
        /// How long the TLS handshake waits.
        handshake: Duration,
        /// How long the response headers wait after the request.
        headers: Duration,
    },
    /// A certificate signed by the right CA whose names leave out the one the check verifies
    /// (with [`FakeJwksServer::with_identity`], a certificate from another CA: it fails alike).
    WrongServerName(String),
    /// A certificate signed by another CA; serves this body.
    WrongCa(String),
    /// Refuses the connection.
    Unreachable,
}

struct Inner {
    mode: Mutex<Mode>,
    good: TlsAcceptor,
    wrong_name: TlsAcceptor,
    wrong_ca: TlsAcceptor,
    ca_pem: String,
    connections: AtomicUsize,
}

/// The fake gateway.
#[derive(Clone)]
pub struct FakeJwksServer(Arc<Inner>);

fn acceptor(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<TlsAcceptor, FakeJwksError> {
    let tls = ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(tls_err)?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

fn ca() -> Result<rcgen::CertifiedIssuer<'static, rcgen::KeyPair>, FakeJwksError> {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(tls_err)?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().map_err(tls_err)?;
    rcgen::CertifiedIssuer::self_signed(params, key).map_err(tls_err)
}

fn leaf_acceptor(
    ca: &rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    san: &str,
) -> Result<TlsAcceptor, FakeJwksError> {
    let key = rcgen::KeyPair::generate().map_err(tls_err)?;
    let leaf = rcgen::CertificateParams::new(vec![san.to_owned()])
        .and_then(|p| p.signed_by(&key, ca))
        .map_err(tls_err)?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    acceptor(vec![leaf.der().clone(), ca.der().clone()], der)
}

impl FakeJwksServer {
    /// A gateway with its own test CA; the good certificate is for [`SERVER_NAME`].
    pub fn new(mode: Mode) -> Result<Self, FakeJwksError> {
        let (right, other) = (ca()?, ca()?);
        Ok(Self(Arc::new(Inner {
            mode: Mutex::new(mode),
            good: leaf_acceptor(&right, SERVER_NAME)?,
            wrong_name: leaf_acceptor(&right, "other.test")?,
            wrong_ca: leaf_acceptor(&other, SERVER_NAME)?,
            ca_pem: right.pem(),
            connections: AtomicUsize::new(0),
        })))
    }

    /// A gateway that serves `certs`' own server certificate: one CA and one name with the
    /// fake OpenShell gateway, so a check and the gateway's gRPC trust the same file.
    pub fn with_identity(mode: Mode, certs: &FakeCerts) -> Result<Self, FakeJwksError> {
        let (cert_pem, key_pem) = certs.server_identity_pem();
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(pem_err)?;
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(pem_err)?;
        let other = ca()?;
        Ok(Self(Arc::new(Inner {
            mode: Mutex::new(mode),
            good: acceptor(chain, key)?,
            wrong_name: leaf_acceptor(&other, "other.test")?,
            wrong_ca: leaf_acceptor(&other, SERVER_NAME)?,
            ca_pem: certs.ca_pem.clone(),
            connections: AtomicUsize::new(0),
        })))
    }

    /// Switches what the next connection gets.
    pub fn set_mode(&self, mode: Mode) {
        *self.0.mode.lock().unwrap_or_else(PoisonError::into_inner) = mode;
    }

    /// Connections accepted so far.
    pub fn connections(&self) -> usize {
        self.0.connections.load(Ordering::SeqCst)
    }

    /// Writes the CA the good certificate chains to (the check's only trust root) into `dir`.
    pub fn write_ca(&self, dir: &Path) -> Result<PathBuf, FakeJwksError> {
        let path = dir.join("gateway-ca.pem");
        std::fs::write(&path, &self.0.ca_pem)?;
        Ok(path)
    }

    /// Also listens on a loopback TCP port, for the tests of the real TCP path.
    pub async fn listen_tcp(&self) -> Result<SocketAddr, FakeJwksError> {
        self.listen_on("127.0.0.1:0").await
    }

    /// As [`Self::listen_tcp`] on `bind` (an IPv6 loopback where the host has one).
    pub async fn listen_on(&self, bind: &str) -> Result<SocketAddr, FakeJwksError> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let inner = Arc::clone(&self.0);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(handle(Arc::clone(&inner), tcp));
            }
        });
        Ok(addr)
    }
}

impl Dial for FakeJwksServer {
    fn dial(&self) -> Dialing<'_> {
        let inner = Arc::clone(&self.0);
        let unreachable = matches!(
            *inner.mode.lock().unwrap_or_else(PoisonError::into_inner),
            Mode::Unreachable
        );
        Box::pin(async move {
            if unreachable {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            let (client, server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(handle(inner, server));
            Ok(Box::new(client) as Box<dyn Duplex>)
        })
    }
}

/// Reads one request head (up to `\r\n\r\n`).
async fn read_request<S: AsyncRead + Unpin>(s: &mut S) {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(b"\r\n\r\n") && seen.len() < 8192 {
        if s.read(&mut byte).await.unwrap_or(0) == 0 {
            return;
        }
        seen.extend_from_slice(&byte);
    }
}

async fn respond<S: AsyncWrite + Unpin>(s: &mut S, status: &str, extra: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body).await;
    let _ = s.shutdown().await;
}

/// Headers promising 1,000 bytes, ten of them, then silence.
async fn stall_body<S: AsyncWrite + Unpin>(s: &mut S) {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"keys\": [";
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.flush().await;
    std::future::pending::<()>().await;
}

fn never() -> Pin<Box<dyn Future<Output = ()> + Send>> {
    Box::pin(std::future::pending())
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(inner: Arc<Inner>, io: S) {
    inner.connections.fetch_add(1, Ordering::SeqCst);
    let mode = inner
        .mode
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let tls = match &mode {
        Mode::StallHandshake => return never().await,
        Mode::SlowStages { handshake, .. } => {
            tokio::time::sleep(*handshake).await;
            &inner.good
        }
        Mode::WrongServerName(_) => &inner.wrong_name,
        Mode::WrongCa(_) => &inner.wrong_ca,
        _ => &inner.good,
    };
    let Ok(mut s) = tls.accept(io).await else {
        return;
    };
    read_request(&mut s).await;
    match mode {
        Mode::Serve(body) | Mode::WrongServerName(body) | Mode::WrongCa(body) => {
            respond(&mut s, "200 OK", "", body.as_bytes()).await;
        }
        Mode::Status(code) => respond(&mut s, &format!("{code} X"), "", b"").await,
        Mode::Redirect => respond(&mut s, "302 Found", "Location: /elsewhere\r\n", b"").await,
        Mode::Oversize => respond(&mut s, "200 OK", "", &vec![b'x'; 70_000]).await,
        Mode::StallBody => stall_body(&mut s).await,
        Mode::SlowStages { headers, .. } => {
            tokio::time::sleep(headers).await;
            stall_body(&mut s).await;
        }
        Mode::StallHandshake | Mode::Unreachable => {}
    }
}

/// The JWKS document the gateway publishes for `keys` (`kid`, raw Ed25519 key).
pub fn jwks_body(keys: &[(&str, [u8; 32])]) -> String {
    let entries: Vec<_> = keys
        .iter()
        .map(|(kid, x)| {
            serde_json::json!({
                "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                "kid": kid, "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x),
            })
        })
        .collect();
    serde_json::json!({ "keys": entries }).to_string()
}

/// The raw Ed25519 key of a `public.pem` the shell reads: the last 32 bytes of its SPKI.
pub fn x_of(public_pem: &Path) -> Result<[u8; 32], FakeJwksError> {
    let text = std::fs::read_to_string(public_pem)?;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(pem_err)?;
    let tail = der
        .len()
        .checked_sub(32)
        .and_then(|from| der.get(from..))
        .ok_or_else(|| pem_err("shorter than a 32-byte key"))?;
    <[u8; 32]>::try_from(tail).map_err(pem_err)
}
