//! Start-up key checks and loads (design/06 §3.2 step 3; SEC-005, OPS-018, design/12 §6).
//!
//! [`check`] holds every key and trust file fortd uses to its `fort_config::keys::REGISTRY`
//! owner and mode, the rule the installer writes them by; only the path comes from config.
//! [`load`] parses what fortd uses itself: the attestation key, the ledger key and the
//! operator certificate. The tool-secret KEK is left to its own loader, which refuses into the
//! refusing tool host instead of stopping fortd (design/10 §3.6). Every failure exits 78 and
//! names the path; no key byte is ever logged.

use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fort_authn::client::Fingerprint;
use fort_config::DaemonConfig;
use fort_config::keys::{self as k, Owner, REGISTRY};
use fort_core::attest::{AttestKey, AttestKeys};
use fort_ledger::keys::LedgerKey;
use x509_parser::pem::parse_x509_pem;
use zeroize::Zeroizing;

use crate::startup::{EX_CONFIG, StartFailure};

/// The uids `Owner::Root` and `Owner::Fort` files must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Owners {
    /// `Owner::Root`: always 0 in the binary.
    pub(crate) root: u32,
    /// `Owner::Fort`: the user fortd runs as.
    pub(crate) fort: u32,
}

impl Owners {
    /// The binary's rule: trust anchors owned by root, Fort's own files by this process's
    /// effective user. No flag or variable changes it (coordinator decision `M08i2-dev no`).
    pub(crate) fn production() -> Option<Self> {
        let fort = crate::wiring::toolhost::effective_uid()?;
        Some(Self { root: 0, fort })
    }
}

/// The owner and mode one file must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) owner: Owner,
    pub(crate) mode: u32,
}

/// Fort-owned secrets with no registry row (the Slack tokens, the console's TLS key).
const SECRET: Rule = Rule {
    owner: Owner::Fort,
    mode: 0o600,
};
/// Fort-owned leaf certificates with no registry row (the console's).
const LEAF: Rule = Rule {
    owner: Owner::Fort,
    mode: 0o644,
};

/// The registry row of the file installed at `default`.
fn registry(default: &str) -> Option<Rule> {
    REGISTRY.iter().find(|f| f.path == default).map(|f| Rule {
        owner: f.owner,
        mode: f.mode,
    })
}

/// One file fortd uses: its config key, its configured path, and its rule (`None`: no row
/// in the registry, which fails closed).
pub(crate) struct Checked<'a> {
    pub(crate) key: &'static str,
    pub(crate) path: &'a Path,
    pub(crate) rule: Option<Rule>,
}

fn by_registry<'a>(key: &'static str, path: &'a Path, default: &str) -> Checked<'a> {
    Checked {
        key,
        path,
        rule: registry(default),
    }
}

fn fixed<'a>(key: &'static str, path: &'a Path, rule: Rule) -> Checked<'a> {
    Checked {
        key,
        path,
        rule: Some(rule),
    }
}

/// The gate's and the interceptor's JWT public keys and kids, checked separately even when
/// they name the same files (SIGHUP re-checks these).
pub(crate) fn jwt_files(cfg: &DaemonConfig) -> Vec<Checked<'_>> {
    let (jwt, icp) = (&cfg.gate.jwt, &cfg.interceptor);
    vec![
        by_registry(
            "gate.jwt.public_key_path",
            &jwt.public_key_path,
            k::GATEWAY_JWT_PUBLIC,
        ),
        by_registry("gate.jwt.kid_path", &jwt.kid_path, k::GATEWAY_JWT_KID),
        by_registry(
            "interceptor.gateway_jwt_public_key",
            &icp.gateway_jwt_public_key,
            k::GATEWAY_JWT_PUBLIC,
        ),
        by_registry(
            "interceptor.gateway_jwt_kid_path",
            &icp.gateway_jwt_kid_path,
            k::GATEWAY_JWT_KID,
        ),
    ]
}

/// Every key and trust file `cfg` puts in use.
pub(crate) fn files(cfg: &DaemonConfig) -> Vec<Checked<'_>> {
    let (api, gate, os) = (&cfg.api, &cfg.gate, &cfg.openshell);
    let mut out = vec![
        by_registry("attest.key_path", &cfg.attest.key_path, k::ATTEST_KEY),
        by_registry("ledger.key_path", &cfg.ledger.key_path, k::LEDGER_KEY),
        by_registry(
            "ledger.otlp.token_path",
            &cfg.ledger.otlp.token_path,
            k::OTLP_TOKEN,
        ),
        by_registry("api.tls_key", &api.tls_key, k::API_TLS_KEY),
        by_registry("api.tls_cert", &api.tls_cert, k::API_TLS_CERT),
        by_registry("api.ca_cert", &api.ca_cert, k::CA_CERT),
        by_registry("gate.tls_key_path", &gate.tls_key_path, k::GATE_TLS_KEY),
        by_registry("gate.tls_cert_path", &gate.tls_cert_path, k::GATE_TLS_CERT),
        by_registry("openshell.client_key", &os.client_key, k::OPERATOR_KEY),
        by_registry("openshell.client_cert", &os.client_cert, k::OPERATOR_CERT),
        by_registry("openshell.ca_cert", &os.ca_cert, k::OPENSHELL_CA_CERT),
    ];
    out.extend(jwt_files(cfg));
    let console = &cfg.console;
    if let (true, Some(cert), Some(key)) = (console.enabled, &console.tls_cert, &console.tls_key) {
        out.push(fixed("console.tls_key", key, SECRET));
        out.push(fixed("console.tls_cert", cert, LEAF));
    }
    let slack = &cfg.slack;
    if slack.enabled {
        out.push(fixed("slack.app_token_path", &slack.app_token_path, SECRET));
        out.push(fixed("slack.bot_token_path", &slack.bot_token_path, SECRET));
        out.push(by_registry(
            "slack.action_key_path",
            &slack.action_key_path,
            k::SLACK_ACTION_KEY,
        ));
    }
    out
}

/// Why a key file is refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyFault {
    Missing,
    Unreadable(ErrorKind),
    Symlink,
    NotAFile,
    Mode { want: u32, got: u32 },
    Owner { want: u32, got: u32 },
    NoRule,
    Malformed(String),
}

impl fmt::Display for KeyFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::Unreadable(kind) => write!(f, "cannot be read ({kind})"),
            Self::Symlink => f.write_str("is a symlink"),
            Self::NotAFile => f.write_str("is not a regular file"),
            Self::Mode { want, got } => write!(f, "mode {got:o}, must be {want:o}"),
            Self::Owner { want, got } => write!(f, "owner uid {got}, must be {want}"),
            Self::NoRule => f.write_str("has no owner and mode rule"),
            Self::Malformed(reason) => f.write_str(reason),
        }
    }
}

/// A refused file: its config key, its path and why.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct KeyFailure {
    pub(crate) key: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) fault: KeyFault,
}

impl KeyFailure {
    fn new(key: &'static str, path: &Path, fault: KeyFault) -> Self {
        Self {
            key,
            path: path.to_owned(),
            fault,
        }
    }

    /// Logs the one error line and gives the exit-78 failure.
    pub(crate) fn into_start(self, step: &'static str) -> StartFailure {
        tracing::error!(
            key = self.key,
            path = %self.path.display(),
            reason = %self.fault,
            "key file refused"
        );
        StartFailure {
            step,
            exit: EX_CONFIG,
        }
    }
}

/// The owner and mode of one file, without following a symlink.
pub(crate) fn check_file(path: &Path, rule: Option<Rule>, owners: Owners) -> Result<(), KeyFault> {
    let rule = rule.ok_or(KeyFault::NoRule)?;
    let meta = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => KeyFault::Missing,
        kind => KeyFault::Unreadable(kind),
    })?;
    if meta.file_type().is_symlink() {
        return Err(KeyFault::Symlink);
    }
    if !meta.file_type().is_file() {
        return Err(KeyFault::NotAFile);
    }
    let got = meta.permissions().mode() & 0o7777;
    if got != rule.mode {
        return Err(KeyFault::Mode {
            want: rule.mode,
            got,
        });
    }
    let want = match rule.owner {
        Owner::Fort => owners.fort,
        Owner::Root => owners.root,
        // fortd never opens a gateway-only key; one listed for it fails closed.
        Owner::Openshell => return Err(KeyFault::NoRule),
    };
    match meta.uid() {
        got if got == want => Ok(()),
        got => Err(KeyFault::Owner { want, got }),
    }
}

fn audit(files: &[Checked<'_>], owners: Owners) -> Result<(), KeyFailure> {
    files.iter().try_for_each(|c| {
        check_file(c.path, c.rule, owners).map_err(|fault| KeyFailure::new(c.key, c.path, fault))
    })
}

/// Every file `cfg` uses against its rule (SEC-005); the first refusal exits 78.
pub(crate) fn check(cfg: &DaemonConfig, owners: Owners) -> Result<(), KeyFailure> {
    audit(&files(cfg), owners)
}

/// The JWT files against their rule, before SIGHUP reloads them.
pub(crate) fn check_jwt(cfg: &DaemonConfig, owners: Owners) -> Result<(), KeyFailure> {
    audit(&jwt_files(cfg), owners)
}

/// What fortd parses itself.
pub(crate) struct Keys {
    pub(crate) attest: Arc<AttestKeys>,
    pub(crate) ledger: Arc<LedgerKey>,
    /// `hex(sha256(DER))` of `openshell.client_cert`, as the gateway reports it.
    pub(crate) operator_fingerprint: String,
}

/// Reads the attestation key, the ledger key and the operator certificate.
pub(crate) fn load(cfg: &DaemonConfig) -> Result<Keys, KeyFailure> {
    let attest_path = &cfg.attest.key_path;
    let attest = read_secret32(attest_path)
        .map_err(|f| KeyFailure::new("attest.key_path", attest_path, f))?;
    let ledger_path = &cfg.ledger.key_path;
    let ledger = LedgerKey::load(ledger_path).map_err(|e| {
        KeyFailure::new(
            "ledger.key_path",
            ledger_path,
            KeyFault::Malformed(e.to_string()),
        )
    })?;
    let cert = &cfg.openshell.client_cert;
    let operator_fingerprint = operator_fingerprint(cert)
        .map_err(|f| KeyFailure::new("openshell.client_cert", cert, f))?;
    Ok(Keys {
        attest: Arc::new(AttestKeys {
            current: AttestKey::new(attest),
            previous: None,
        }),
        ledger: Arc::new(ledger),
        operator_fingerprint,
    })
}

/// Exactly 32 bytes, into a buffer zeroed on drop.
fn read_secret32(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyFault> {
    let mut file = File::open(path).map_err(|e| KeyFault::Unreadable(e.kind()))?;
    let mut secret = Zeroizing::new([0u8; 32]);
    let short = || KeyFault::Malformed("must be exactly 32 bytes".to_owned());
    file.read_exact(secret.as_mut())
        .map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => short(),
            kind => KeyFault::Unreadable(kind),
        })?;
    match file.read(&mut [0u8; 1]) {
        Ok(0) => Ok(secret),
        Ok(_) => Err(short()),
        Err(e) => Err(KeyFault::Unreadable(e.kind())),
    }
}

/// The certificate's SHA-256 over its DER, as `fort` and the gateway print it.
pub(crate) fn operator_fingerprint(cert: &Path) -> Result<String, KeyFault> {
    let pem = fs::read(cert).map_err(|e| KeyFault::Unreadable(e.kind()))?;
    let (_, block) = parse_x509_pem(&pem)
        .map_err(|_| KeyFault::Malformed("not a PEM certificate".to_owned()))?;
    if block.label != "CERTIFICATE" {
        return Err(KeyFault::Malformed("not a PEM certificate".to_owned()));
    }
    Ok(Fingerprint::of_der(&block.contents).to_string())
}

#[cfg(test)]
#[path = "keys_tests.rs"]
mod tests;
