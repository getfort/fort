//! D22: the operator console (design/17 §2.3, §4). An enabled console must answer `GET /` on
//! `console.listen`: plain HTTP on loopback, or TLS that serves exactly the operator's
//! certificate (`console.tls_cert`), checked byte for byte with no public roots and no host
//! name match. Every `ok` names the redirect URI to register at the IdP.

use std::io::{self, Read as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};
use x509_parser::pem::parse_x509_pem;

use super::ids::D22;
use super::{Check, Run};

/// The connect, read and write bound of each step.
const TIMEOUT: Duration = Duration::from_secs(2);

/// At most this much of the answer is read.
const MAX_READ: u64 = 4096;

/// The line fort-console serves when it was built without the SPA.
const NOT_BUILT: &str = "console not built";

/// SNI when `public_url`'s host is not a DNS name: the pin, not the name, is what is checked.
const FIXED_SNI: &str = "console.fort.invalid";

const FIX_UNIT: &str = "check journalctl -u fortd";
const FIX_BUILD: &str = "rebuild fortd after cargo xtask console build";
const FIX_TLS: &str = "check console.tls_cert and console.tls_key";
const TLS_FAILED: &str = "TLS to console.listen failed or served another certificate";

/// D22: disabled is `info`; enabled, the console must answer on its listener.
pub fn d22(r: &Run<'_>) -> Result<Check, String> {
    let cfg = r.cfg.as_ref().map_err(Clone::clone)?;
    let c = &cfg.console;
    if !c.enabled {
        return Ok(D22.info("disabled"));
    }
    let pin = match c.tls_cert.as_ref().filter(|_| c.tls()) {
        None => None,
        Some(path) => match pin(r, path) {
            Ok(der) => Some(der),
            Err(row) => return Ok(row),
        },
    };
    Ok(probe(c.listen, &c.public_url, pin.as_deref()))
}

/// The first certificate of `console.tls_cert` (DER), or the row when it cannot be read:
/// `skip` when not root, else `fail`.
fn pin(r: &Run<'_>, path: &Path) -> Result<Vec<u8>, Check> {
    let shown = path.display();
    let Ok(pem) = std::fs::read(r.ctx.layout.path(&path.to_string_lossy())) else {
        return Err(if r.root {
            D22.fail(format!("{shown} cannot be read"), FIX_TLS)
        } else {
            D22.skip_not_root()
        });
    };
    first_cert(&pem).ok_or_else(|| D22.fail(format!("{shown} holds no PEM certificate"), FIX_TLS))
}

/// The DER of the first PEM block of `pem` when it is a certificate.
fn first_cert(pem: &[u8]) -> Option<Vec<u8>> {
    let (_, block) = parse_x509_pem(pem).ok()?;
    (block.label == "CERTIFICATE").then_some(block.contents)
}

/// One `GET /` to the console at `listen`: plain HTTP when `pin` is `None`, else TLS that
/// accepts only the end-entity certificate `pin` (DER).
pub(crate) fn probe(listen: SocketAddr, public_url: &str, pin: Option<&[u8]>) -> Check {
    let not_serving = || D22.fail(format!("not serving at {listen}"), FIX_UNIT);
    let Ok(tcp) = TcpStream::connect_timeout(&dial(listen), TIMEOUT) else {
        return not_serving();
    };
    if tcp.set_read_timeout(Some(TIMEOUT)).is_err() || tcp.set_write_timeout(Some(TIMEOUT)).is_err()
    {
        return not_serving();
    }
    let authority = authority(public_url).map_or_else(|| listen.to_string(), str::to_owned);
    let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    let answer = match pin {
        None => exchange(tcp, &request),
        Some(der) => match tls_exchange(tcp, &authority, der, &request) {
            Ok(answer) => answer,
            Err(Handshake) => return D22.fail(TLS_FAILED, FIX_TLS),
        },
    };
    let Ok(answer) = answer else {
        return D22.fail(format!("no HTTP answer at {listen}"), FIX_UNIT);
    };
    judge(listen, public_url, pin.is_some(), &answer)
}

/// The row for the console's answer.
fn judge(listen: SocketAddr, public_url: &str, tls: bool, answer: &[u8]) -> Check {
    let text = String::from_utf8_lossy(answer);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("none");
    if status != "200" {
        let why = format!("console at {listen} answered HTTP status {status}");
        return D22.fail(why, FIX_UNIT);
    }
    if text.contains(NOT_BUILT) {
        return D22.warn(NOT_BUILT, FIX_BUILD);
    }
    let how = if tls { "over TLS" } else { "plain HTTP" };
    let base = public_url.strip_suffix('/').unwrap_or(public_url);
    D22.ok(format!(
        "serving at {listen} {how}; redirect URI {base}/auth/callback"
    ))
}

/// Where to connect: `listen`, with loopback for an unspecified address.
fn dial(listen: SocketAddr) -> SocketAddr {
    let ip = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, listen.port())
}

/// `public_url`'s `host[:port]`, as a browser sends it in `Host`.
fn authority(public_url: &str) -> Option<&str> {
    let rest = public_url.split_once("://")?.1;
    let authority = rest.split('/').next()?;
    (!authority.is_empty()).then_some(authority)
}

/// The host part of an authority, without an IPv6 literal's brackets.
fn host_of(authority: &str) -> &str {
    match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map_or(rest, |(h, _)| h),
        None => authority.split_once(':').map_or(authority, |(h, _)| h),
    }
}

/// Writes `request` and reads at most [`MAX_READ`] bytes of the answer.
fn exchange<S: io::Read + io::Write>(mut s: S, request: &str) -> io::Result<Vec<u8>> {
    s.write_all(request.as_bytes())?;
    s.flush()?;
    let mut out = Vec::new();
    match s.take(MAX_READ).read_to_end(&mut out) {
        Ok(_) => Ok(out),
        // A peer that closes without close_notify still gave its answer.
        Err(_) if !out.is_empty() => Ok(out),
        Err(e) => Err(e),
    }
}

/// The TLS handshake failed or the server's certificate is not the pinned one.
struct Handshake;

/// [`exchange`] over TLS that trusts only `pin`.
fn tls_exchange(
    mut tcp: TcpStream,
    authority: &str,
    pin: &[u8],
    request: &str,
) -> Result<io::Result<Vec<u8>>, Handshake> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(Pinned {
        der: pin.to_vec(),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Handshake)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = match ServerName::try_from(host_of(authority).to_owned()) {
        Ok(n @ ServerName::DnsName(_)) => n,
        _ => ServerName::try_from(FIXED_SNI).map_err(|_| Handshake)?,
    };
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|_| Handshake)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|_| Handshake)?;
    }
    Ok(exchange(rustls::Stream::new(&mut conn, &mut tcp), request))
}

/// Accepts exactly one end-entity certificate, byte for byte; the handshake signatures are
/// still checked against it with the provider's algorithms.
#[derive(Debug)]
struct Pinned {
    der: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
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

#[cfg(test)]
#[path = "console_tests.rs"]
mod tests;
