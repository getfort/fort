//! The fake gateway's operator mTLS (M0 L-B1): a test CA, a `localhost` server certificate, an
//! `OU=operator` client certificate and a plain user one. Only a peer whose leaf names
//! `OU=operator` gets in; any other caller, without a certificate included, is
//! `UNAUTHENTICATED` "missing authorization header", as the gateway answered.

use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use sha2::{Digest, Sha256};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};
use tonic::{Request, Status};

use super::FakeServerError;

/// The TLS name the server certificate carries (the adapter's default `tls_server_name`).
pub const SERVER_NAME: &str = "localhost";

/// PEM material for one test run.
#[derive(Clone, Debug)]
pub struct FakeCerts {
    /// The CA that signed every certificate below.
    pub ca_pem: String,
    /// The TLS name of the server certificate.
    pub server_name: String,
    /// The `OU=operator` client certificate.
    pub operator_cert_pem: String,
    /// Its private key (PKCS#8).
    pub operator_key_pem: String,
    /// A client certificate from the same CA without `OU=operator`.
    pub user_cert_pem: String,
    /// Its private key (PKCS#8).
    pub user_key_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
}

fn tls_err(e: impl std::fmt::Display) -> FakeServerError {
    FakeServerError::Tls(e.to_string())
}

fn leaf(
    cn: &str,
    ou: Option<&str>,
    sans: Vec<String>,
    ca: &Issuer<'_, KeyPair>,
) -> Result<(String, String), FakeServerError> {
    let key = KeyPair::generate().map_err(tls_err)?;
    let mut params = CertificateParams::new(sans).map_err(tls_err)?;
    params.distinguished_name.push(DnType::CommonName, cn);
    if let Some(ou) = ou {
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, ou);
    }
    let cert = params.signed_by(&key, ca).map_err(tls_err)?;
    Ok((cert.pem(), key.serialize_pem()))
}

impl FakeCerts {
    /// Fresh certificates.
    pub(crate) fn generate() -> Result<Self, FakeServerError> {
        let ca_key = KeyPair::generate().map_err(tls_err)?;
        let mut ca_params = CertificateParams::new(Vec::new()).map_err(tls_err)?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "fake openshell ca");
        let ca_pem = ca_params.self_signed(&ca_key).map_err(tls_err)?.pem();
        let ca = Issuer::new(ca_params, ca_key);
        let (server_cert_pem, server_key_pem) =
            leaf("openshell-gateway", None, vec![SERVER_NAME.to_owned()], &ca)?;
        let (operator_cert_pem, operator_key_pem) =
            leaf("fortd", Some("operator"), Vec::new(), &ca)?;
        let (user_cert_pem, user_key_pem) = leaf("someone", None, Vec::new(), &ca)?;
        Ok(Self {
            ca_pem,
            server_name: SERVER_NAME.to_owned(),
            operator_cert_pem,
            operator_key_pem,
            user_cert_pem,
            user_key_pem,
            server_cert_pem,
            server_key_pem,
        })
    }

    /// The server certificate and its private key (PKCS#8), both PEM: what a second fake served on
    /// the gateway's address (a JWKS endpoint) presents, so it shares this CA and name.
    pub fn server_identity_pem(&self) -> (&str, &str) {
        (&self.server_cert_pem, &self.server_key_pem)
    }

    /// Server TLS that asks for, but does not require, a client certificate: the check is
    /// per RPC ([`authorize`]), so a caller without one gets a gRPC status, not a failed
    /// handshake.
    pub(crate) fn server_tls(&self) -> ServerTlsConfig {
        ServerTlsConfig::new()
            .identity(Identity::from_pem(
                &self.server_cert_pem,
                &self.server_key_pem,
            ))
            .client_ca_root(Certificate::from_pem(&self.ca_pem))
            .client_auth_optional(true)
    }
}

/// The caller as the gateway's interceptor principal sees it (M0 L-B2).
#[derive(Clone, Debug, Default)]
pub(crate) struct Caller {
    /// The leaf's common name.
    pub subject: String,
    /// `sha256` of the leaf's DER, lowercase hex.
    pub certificate_sha256: String,
}

/// Admits only an `OU=operator` peer certificate; counts, in `bearers`, every request that
/// carried an `authorization` header.
pub(crate) fn authorize<T>(req: &Request<T>, bearers: &AtomicU64) -> Result<Caller, Status> {
    if req.metadata().contains_key("authorization") {
        bearers.fetch_add(1, Ordering::Relaxed);
    }
    let certs = req.peer_certs();
    let leaf = certs.as_ref().and_then(|c| c.first());
    match leaf {
        Some(der) if dn_value(der.as_ref(), OID_OU).as_deref() == Some("operator") => Ok(Caller {
            subject: dn_value(der.as_ref(), OID_CN).unwrap_or_default(),
            certificate_sha256: hex(&Sha256::digest(der.as_ref())),
        }),
        _ => Err(Status::unauthenticated("missing authorization header")),
    }
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_OU: &[u8] = &[0x55, 0x04, 0x0b];

/// The subject's string value for attribute type `oid` (`06 03 <oid> <string tag> <len>
/// <value>`): the last match in the DER, since the subject DN follows the issuer DN in the
/// certificate and the certificates this module issues carry no such OID in extensions.
fn dn_value(der: &[u8], oid: &[u8]) -> Option<String> {
    let needle = [&[0x06, 0x03][..], oid].concat();
    let at = der
        .windows(needle.len())
        .rposition(|w| w == needle.as_slice())?;
    let rest = der.get(at.checked_add(needle.len())?..)?;
    let (&tag, rest) = rest.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let string = matches!(tag, 0x0c | 0x13 | 0x16);
    let value = rest.get(..usize::from(len))?;
    (string && len < 0x80)
        .then(|| String::from_utf8(value.to_vec()).ok())
        .flatten()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
