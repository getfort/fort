//! Certificates for `fort up` (design/11 S10–S12, §3.5): the Fort CA and its two TLS leaves,
//! the ephemeral OpenShell CA with the gateway's server certificate and the one operator
//! certificate, and the gateway's extension-JWT key with its `public.pem` and `kid`.
//!
//! The OpenShell CA's key pair exists only inside `issue_openshell_set`: it is never
//! serialized or written, so no one can mint a second `OU=operator` certificate without
//! replacing the CA (OPS-008, `[decision]` R2). Existing files are reused only as a coherent set:
//! every key matches its certificate, every leaf verifies against its CA, and the JWT public key
//! and `kid` derive from the signing key. Anything else refuses.

use std::net::{IpAddr, Ipv4Addr};

use fort_config::keys::{self, KeyKind};
use fort_core::time::TimestampMs;
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, SanType, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use x509_parser::certificate::X509Certificate;
use x509_parser::pem::parse_x509_pem;
use zeroize::Zeroizing;

use super::keys::{
    KeysReport, Layout, OpsError, Owners, check_kind, hex, random32, read_existing, spec,
};

const FORT_CA_DAYS: i64 = 3650;
const LEAF_DAYS: i64 = 397;
const OPENSHELL_DAYS: i64 = 1826;

/// What the certificates name, and the injected clock their validity starts at.
#[derive(Clone, Debug)]
pub struct PkiInput {
    /// The VM's hostname (`CN=Fort CA <hostname>`, and an API SAN).
    pub hostname: String,
    /// The API listener's address (an API SAN).
    pub api_addr: IpAddr,
    /// The `--api-name`s (API SANs).
    pub api_names: Vec<String>,
    /// Now; every certificate is valid from here.
    pub now: TimestampMs,
}

/// A certificate and its private key, as PEM.
pub(crate) struct Issued {
    pub(crate) cert: String,
    pub(crate) key: Zeroizing<String>,
}

/// One Fort TLS leaf.
pub(crate) struct Leaf {
    pub(crate) set: &'static str,
    pub(crate) cert: &'static str,
    pub(crate) key: &'static str,
}

/// The API and gate leaves (design/11 §3.5).
pub(crate) const LEAVES: [Leaf; 2] = [
    Leaf {
        set: "api-tls",
        cert: keys::API_TLS_CERT,
        key: keys::API_TLS_KEY,
    },
    Leaf {
        set: "mcp-gate-tls",
        cert: keys::GATE_TLS_CERT,
        key: keys::GATE_TLS_KEY,
    },
];

/// The OpenShell set's files, in the order [`OpenshellSet::files`] gives their bytes.
pub(crate) const OPENSHELL_FILES: [&str; 5] = [
    keys::OPENSHELL_CA_CERT,
    keys::OPENSHELL_SERVER_CERT,
    keys::OPENSHELL_SERVER_KEY,
    keys::OPERATOR_CERT,
    keys::OPERATOR_KEY,
];

/// A new OpenShell CA certificate, server pair and operator pair. It holds no CA key.
pub(crate) struct OpenshellSet {
    ca: String,
    server: Issued,
    operator: Issued,
}

impl OpenshellSet {
    /// `(path, bytes)` for each of [`OPENSHELL_FILES`].
    pub(crate) fn files(&self) -> [(&'static str, &[u8]); 5] {
        [
            (keys::OPENSHELL_CA_CERT, self.ca.as_bytes()),
            (keys::OPENSHELL_SERVER_CERT, self.server.cert.as_bytes()),
            (keys::OPENSHELL_SERVER_KEY, self.server.key.as_bytes()),
            (keys::OPERATOR_CERT, self.operator.cert.as_bytes()),
            (keys::OPERATOR_KEY, self.operator.key.as_bytes()),
        ]
    }
}

/// The gateway's extension-JWT key: PKCS#8 signing key, SPKI public key and `kid`.
pub(crate) struct JwtSet {
    signing: Zeroizing<String>,
    public: String,
    kid: String,
}

impl JwtSet {
    /// `(path, bytes)` for `signing.pem`, `public.pem` and `kid`.
    pub(crate) fn files(&self) -> [(&'static str, &[u8]); 3] {
        [
            (keys::GATEWAY_JWT_SIGNING, self.signing.as_bytes()),
            (keys::GATEWAY_JWT_PUBLIC, self.public.as_bytes()),
            (keys::GATEWAY_JWT_KID, self.kid.as_bytes()),
        ]
    }
}

fn cert_err(_: rcgen::Error) -> OpsError {
    OpsError::Cert("rcgen")
}

/// Whether `bytes` is one PEM block of the label `kind` names, and parses.
pub(crate) fn pem_is(kind: KeyKind, bytes: &[u8]) -> bool {
    let Ok((_, pem)) = parse_x509_pem(bytes) else {
        return false;
    };
    match kind {
        KeyKind::CertPem => pem.label == "CERTIFICATE" && pem.parse_x509().is_ok(),
        KeyKind::PrivatePem => pem.label == "PRIVATE KEY" && key_pair(bytes).is_some(),
        KeyKind::PublicPem => pem.label == "PUBLIC KEY",
        _ => false,
    }
}

pub(crate) fn key_pair(pem: &[u8]) -> Option<KeyPair> {
    KeyPair::from_pem(std::str::from_utf8(pem).ok()?).ok()
}

/// Runs `f` on the certificate in `pem`; `None` if it does not parse.
pub(crate) fn with_cert<T>(
    pem: &[u8],
    f: impl FnOnce(&X509Certificate<'_>) -> Option<T>,
) -> Option<T> {
    let (_, block) = parse_x509_pem(pem).ok()?;
    let cert = block.parse_x509().ok()?;
    f(&cert)
}

/// The key's public key is the certificate's.
fn pair_matches(key_pem: &[u8], cert_pem: &[u8]) -> bool {
    key_pair(key_pem).is_some_and(|key| {
        with_cert(cert_pem, |cert| {
            Some(cert.public_key().subject_public_key.data.as_ref() == key.public_key_raw())
        })
        .unwrap_or(false)
    })
}

/// `cert_pem`'s signature verifies against `ca_pem`'s public key.
fn signed_by(cert_pem: &[u8], ca_pem: &[u8]) -> bool {
    with_cert(ca_pem, |ca| {
        with_cert(cert_pem, |cert| {
            Some(cert.verify_signature(Some(ca.public_key())).is_ok())
        })
    })
    .unwrap_or(false)
}

fn base_params(
    names: &[(DnType, &str)],
    now: TimestampMs,
    days: i64,
) -> Result<CertificateParams, OpsError> {
    let clock = || OpsError::Cert("clock out of range");
    let start = OffsetDateTime::from_unix_timestamp(now.as_millis().div_euclid(1000))
        .map_err(|_| clock())?;
    let mut serial = random32()?;
    if let Some(first) = serial.first_mut() {
        *first &= 0x7f;
    }
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    for (ty, value) in names {
        params.distinguished_name.push(ty.clone(), *value);
    }
    params.not_before = start;
    params.not_after = start.checked_add(Duration::days(days)).ok_or_else(clock)?;
    params.serial_number = Some(SerialNumber::from_slice(serial.get(..16).unwrap_or(&[1])));
    Ok(params)
}

fn ca_params(
    names: &[(DnType, &str)],
    now: TimestampMs,
    days: i64,
) -> Result<CertificateParams, OpsError> {
    let mut params = base_params(names, now, days)?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params)
}

fn leaf_params(
    names: &[(DnType, &str)],
    sans: Vec<SanType>,
    usage: ExtendedKeyUsagePurpose,
    now: TimestampMs,
    days: i64,
) -> Result<CertificateParams, OpsError> {
    let mut params = base_params(names, now, days)?;
    params.subject_alt_names = sans;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    params.is_ca = IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

fn new_key() -> Result<KeyPair, OpsError> {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(cert_err)
}

/// Signs `params` over a new P-256 key with `issuer`.
fn issue(params: &CertificateParams, issuer: &Issuer<'_, &KeyPair>) -> Result<Issued, OpsError> {
    let key = new_key()?;
    let cert = params.signed_by(&key, issuer).map_err(cert_err)?;
    Ok(Issued {
        cert: cert.pem(),
        key: Zeroizing::new(key.serialize_pem()),
    })
}

fn dns(name: &str) -> Result<SanType, OpsError> {
    Ia5String::try_from(name)
        .map(SanType::DnsName)
        .map_err(|_| OpsError::Cert("a DNS name is not ASCII"))
}

fn leaf_for(leaf: &Leaf, input: &PkiInput) -> Result<CertificateParams, OpsError> {
    let server = ExtendedKeyUsagePurpose::ServerAuth;
    if leaf.key == keys::GATE_TLS_KEY {
        let sans = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        return leaf_params(
            &[(DnType::CommonName, "Fort gate")],
            sans,
            server,
            input.now,
            LEAF_DAYS,
        );
    }
    let mut sans = vec![SanType::IpAddress(input.api_addr)];
    for name in input.api_names.iter().chain([&input.hostname]) {
        let san = dns(name)?;
        if !sans.contains(&san) {
            sans.push(san);
        }
    }
    leaf_params(
        &[(DnType::CommonName, "Fort API")],
        sans,
        server,
        input.now,
        LEAF_DAYS,
    )
}

/// A key and its certificate. Both absent: `issue` them. Both present: keep them if the key
/// matches the certificate and `signed` accepts it. One alone: [`OpsError::PartialPki`].
fn ensure_pair(
    layout: &Layout,
    owners: &Owners,
    set: &'static str,
    (key, cert): (&'static str, &'static str),
    signed: impl FnOnce(&[u8]) -> bool,
    issue: impl FnOnce() -> Result<Issued, OpsError>,
) -> Result<KeysReport, OpsError> {
    let mut report = KeysReport::default();
    let (key_path, cert_path) = (layout.path(key), layout.path(cert));
    match (read_existing(&key_path)?, read_existing(&cert_path)?) {
        (None, None) => {
            let issued = issue()?;
            report.create(layout, owners, key, issued.key.as_bytes())?;
            report.create(layout, owners, cert, issued.cert.as_bytes())?;
        }
        (Some(key_pem), Some(cert_pem)) => {
            check_kind(&key_path, KeyKind::PrivatePem, &key_pem)?;
            check_kind(&cert_path, KeyKind::CertPem, &cert_pem)?;
            if !(pair_matches(&key_pem, &cert_pem) && signed(&cert_pem)) {
                return Err(OpsError::IncoherentPki { set });
            }
            report.keep_file(layout, owners, key)?;
            report.keep_file(layout, owners, cert)?;
        }
        _ => return Err(OpsError::PartialPki { set }),
    }
    Ok(report)
}

/// S10: the Fort CA (P-256, 10 years, `CN=Fort CA <hostname>`, pathlen 0), created when absent
/// and kept when its key matches its certificate.
pub fn ensure_fort_ca(
    layout: &Layout,
    owners: &Owners,
    input: &PkiInput,
) -> Result<KeysReport, OpsError> {
    let files = (keys::CA_KEY, keys::CA_CERT);
    ensure_pair(
        layout,
        owners,
        "fort-ca",
        files,
        |_| true,
        || {
            let key = new_key()?;
            let cn = format!("Fort CA {}", input.hostname);
            let params = ca_params(&[(DnType::CommonName, &cn)], input.now, FORT_CA_DAYS)?;
            let cert = params.self_signed(&key).map_err(cert_err)?;
            Ok(Issued {
                cert: cert.pem(),
                key: Zeroizing::new(key.serialize_pem()),
            })
        },
    )
}

/// The existing Fort CA's key and certificate, refused unless they match.
pub(crate) fn load_fort_ca(layout: &Layout) -> Result<(KeyPair, Zeroizing<Vec<u8>>), OpsError> {
    let key = read_existing(&layout.path(keys::CA_KEY))?;
    let cert = read_existing(&layout.path(keys::CA_CERT))?;
    let (Some(key), Some(cert)) = (key, cert) else {
        return Err(OpsError::PartialPki { set: "fort-ca" });
    };
    if !pair_matches(&key, &cert) {
        return Err(OpsError::IncoherentPki { set: "fort-ca" });
    }
    let pair = key_pair(&key).ok_or(OpsError::IncoherentPki { set: "fort-ca" })?;
    Ok((pair, cert))
}

/// Issues `leaf` from the Fort CA.
pub(crate) fn issue_leaf(
    leaf: &Leaf,
    input: &PkiInput,
    ca_key: &KeyPair,
    ca_cert: &[u8],
) -> Result<Issued, OpsError> {
    let key = new_key()?;
    Ok(Issued {
        cert: sign_leaf(leaf, input, (ca_key, ca_cert), &key)?,
        key: Zeroizing::new(key.serialize_pem()),
    })
}

/// Signs `leaf` over `key` with the Fort CA; the certificate as PEM.
pub(crate) fn sign_leaf(
    leaf: &Leaf,
    input: &PkiInput,
    (ca_key, ca_cert): (&KeyPair, &[u8]),
    key: &KeyPair,
) -> Result<String, OpsError> {
    let ca_pem =
        std::str::from_utf8(ca_cert).map_err(|_| OpsError::IncoherentPki { set: "fort-ca" })?;
    let issuer = Issuer::from_ca_cert_pem(ca_pem, ca_key).map_err(cert_err)?;
    let cert = leaf_for(leaf, input)?.signed_by(key, &issuer);
    Ok(cert.map_err(cert_err)?.pem())
}

/// S10: the API leaf (SANs: the API address, the `--api-name`s, the hostname) and the gate leaf
/// (SAN `IP:127.0.0.1` only), both P-256 and 397 days, issued when absent. An existing pair is
/// kept only if its key matches and the Fort CA signed it, and is renewed over its key when
/// fewer than 30 days are left. The Fort CA itself is never renewed here: replacing it is
/// `--reset-trust` for every CLI (AUTH-003), and `doctor` warns before it expires.
pub fn ensure_leaves(
    layout: &Layout,
    owners: &Owners,
    input: &PkiInput,
) -> Result<KeysReport, OpsError> {
    let (ca_key, ca_cert) = load_fort_ca(layout)?;
    let mut report = KeysReport::default();
    for leaf in &LEAVES {
        report.merge(ensure_pair(
            layout,
            owners,
            leaf.set,
            (leaf.key, leaf.cert),
            |cert| signed_by(cert, &ca_cert),
            || issue_leaf(leaf, input, &ca_key, &ca_cert),
        )?);
        if super::rotate::renew_leaf(layout, owners, leaf, input, (&ca_key, &ca_cert))? {
            let cert = layout.path(leaf.cert);
            report.unchanged.retain(|p| *p != cert);
            report.fixed.retain(|p| *p != cert);
            report.renewed.push(cert);
        }
    }
    Ok(report)
}

/// S11: a new OpenShell CA (P-256, 5 years) signs the gateway's server certificate (SANs
/// `IP:127.0.0.1`, `DNS:localhost`) and exactly one `CN=fortd, OU=operator, O=Fort` client
/// certificate. The CA's key pair is a local of this function: it is never serialized, and it
/// drops when the function returns (OPS-008).
pub(crate) fn issue_openshell_set(now: TimestampMs) -> Result<OpenshellSet, OpsError> {
    let ca_key = new_key()?;
    let names = [
        (DnType::CommonName, "Fort OpenShell CA"),
        (DnType::OrganizationName, "Fort"),
    ];
    let ca_params = ca_params(&names, now, OPENSHELL_DAYS)?;
    let ca_cert = ca_params.self_signed(&ca_key).map_err(cert_err)?;
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let server_sans = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        dns("localhost")?,
    ];
    let server = leaf_params(
        &[(DnType::CommonName, "openshell-gateway")],
        server_sans,
        ExtendedKeyUsagePurpose::ServerAuth,
        now,
        OPENSHELL_DAYS,
    )?;
    let operator_names = [
        (DnType::CommonName, "fortd"),
        (DnType::OrganizationalUnitName, "operator"),
        (DnType::OrganizationName, "Fort"),
    ];
    let operator = leaf_params(
        &operator_names,
        Vec::new(),
        ExtendedKeyUsagePurpose::ClientAuth,
        now,
        OPENSHELL_DAYS,
    )?;
    Ok(OpenshellSet {
        ca: ca_cert.pem(),
        server: issue(&server, &issuer)?,
        operator: issue(&operator, &issuer)?,
    })
}

/// S11: issues and writes the OpenShell set when none of it exists. All of it present is kept
/// only as a coherent set; part of it is [`OpsError::PartialPki`]. Only `--rotate
/// openshell-pki` replaces it (there is no CA key to repair it with).
pub fn ensure_openshell_pki(
    layout: &Layout,
    owners: &Owners,
    input: &PkiInput,
) -> Result<KeysReport, OpsError> {
    let mut found = Vec::new();
    for path in OPENSHELL_FILES {
        let full = layout.path(path);
        if let Some(bytes) = read_existing(&full)? {
            check_kind(&full, spec(path)?.kind, &bytes)?;
            found.push(bytes);
        }
    }
    let mut report = KeysReport::default();
    if found.is_empty() {
        let set = issue_openshell_set(input.now)?;
        for (path, bytes) in set.files() {
            report.create(layout, owners, path, bytes)?;
        }
        return Ok(report);
    }
    let [ca, server_cert, server_key, operator_cert, operator_key] = found.as_slice() else {
        return Err(OpsError::PartialPki {
            set: "openshell-pki",
        });
    };
    let coherent = pair_matches(server_key, server_cert)
        && pair_matches(operator_key, operator_cert)
        && signed_by(server_cert, ca)
        && signed_by(operator_cert, ca);
    if !coherent {
        return Err(OpsError::IncoherentPki {
            set: "openshell-pki",
        });
    }
    for path in OPENSHELL_FILES {
        report.keep_file(layout, owners, path)?;
    }
    Ok(report)
}

/// A new Ed25519 extension-JWT key with its public key and `kid`.
pub(crate) fn new_jwt() -> Result<JwtSet, OpsError> {
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(cert_err)?;
    Ok(jwt_of(&key))
}

/// The `public.pem` and `kid` an Ed25519 `signing.pem` derives (`fort doctor` D20); `None`
/// when it is not one.
pub(crate) fn jwt_public_of(signing_pem: &[u8]) -> Option<(String, String)> {
    let key = key_pair(signing_pem).filter(|k| k.algorithm() == &PKCS_ED25519)?;
    let set = jwt_of(&key);
    Some((set.public, set.kid))
}

/// `kid` = the first 16 hex characters of SHA-256 of the raw public key, and LF.
fn jwt_of(key: &KeyPair) -> JwtSet {
    let digest = Sha256::digest(key.public_key_raw());
    let kid = hex(digest.get(..8).unwrap_or_default());
    JwtSet {
        signing: Zeroizing::new(key.serialize_pem()),
        public: key.public_key_pem(),
        kid: format!("{kid}\n"),
    }
}

/// S12: `signing.pem` (Ed25519 PKCS#8, `openshell` 0600), `public.pem` and `kid` (root 0644).
/// A missing `public.pem` or `kid` is derived from an existing `signing.pem`; one that does not
/// derive from it is [`OpsError::IncoherentPki`]; either without `signing.pem` is partial.
pub fn ensure_gateway_jwt(layout: &Layout, owners: &Owners) -> Result<KeysReport, OpsError> {
    let set = "gateway-jwt";
    let signing_path = layout.path(keys::GATEWAY_JWT_SIGNING);
    let jwt = if let Some(pem) = read_existing(&signing_path)? {
        check_kind(&signing_path, KeyKind::PrivatePem, &pem)?;
        let key = key_pair(&pem).ok_or(OpsError::IncoherentPki { set })?;
        if key.algorithm() != &PKCS_ED25519 {
            return Err(OpsError::IncoherentPki { set });
        }
        jwt_of(&key)
    } else {
        for path in [keys::GATEWAY_JWT_PUBLIC, keys::GATEWAY_JWT_KID] {
            if read_existing(&layout.path(path))?.is_some() {
                return Err(OpsError::PartialPki { set });
            }
        }
        new_jwt()?
    };
    let mut report = KeysReport::default();
    for (path, bytes) in jwt.files() {
        match read_existing(&layout.path(path))? {
            None => report.create(layout, owners, path, bytes)?,
            // The signing key was checked above; the public files must derive from it.
            Some(old)
                if path == keys::GATEWAY_JWT_SIGNING
                    || old.trim_ascii_end() == bytes.trim_ascii_end() =>
            {
                report.keep_file(layout, owners, path)?;
            }
            Some(_) => return Err(OpsError::IncoherentPki { set }),
        }
    }
    Ok(report)
}

/// S10–S12 in order: the Fort CA, its leaves, the OpenShell set and the gateway JWT key.
pub fn ensure_pki(
    layout: &Layout,
    owners: &Owners,
    input: &PkiInput,
) -> Result<KeysReport, OpsError> {
    let mut report = ensure_fort_ca(layout, owners, input)?;
    report.merge(ensure_leaves(layout, owners, input)?);
    report.merge(ensure_openshell_pki(layout, owners, input)?);
    report.merge(ensure_gateway_jwt(layout, owners)?);
    Ok(report)
}
