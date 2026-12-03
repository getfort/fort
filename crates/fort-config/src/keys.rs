//! Key purposes and key-file paths (R25; paths, owners and modes per design/11 §3.3/§3.5, R37;
//! inventory design/12 §6). Each key has exactly one purpose (SEC-010): [`REGISTRY`] lists every
//! file `fort up` creates with its owner, mode and kind (M15c), and [`check_unique`] proves the
//! purpose-to-file map is one to one. Gateway-only secrets (`/etc/openshell/jwt/signing.pem`,
//! `/etc/openshell/tls/server.key`, the OpenShell credential KEK) belong to the `openshell` user
//! and are never opened by `fortd`, so they have no purpose here.

/// What a key is used for. One file per purpose, one purpose per file (SEC-010).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyPurpose {
    /// Relay attestation HMAC (`attest.key`).
    Attestation,
    /// Ledger checkpoint signing, Ed25519 (`ledger.ed25519`).
    CheckpointSigning,
    /// The Fort CA that issues the API and gate TLS leaves (`ca.key`).
    TlsCa,
    /// The API TLS leaf (`tls/api.key`).
    ApiTls,
    /// The gate TLS leaf (`tls/mcp-gate.key`).
    GateTls,
    /// fortd's `OU=operator` client certificate for the gateway (`openshell-operator.key`).
    GatewayOperator,
    /// The OTLP ingest bearer (`otlp.token`).
    OtlpAuth,
    /// Local-token hashing pepper (`token.pepper`).
    TokenHashing,
    /// Local-password hashing pepper (`local-password.pepper`, design/18 §2); never `token.pepper`.
    LocalPasswordHashing,
    /// Tool-secret sealing KEK (`toolsecrets.kek`). It also derives the separate
    /// request-fingerprint key for `PutToolSecret` retries (design/10 §2.3).
    SecretSealing,
    /// MAC on Slack card button values (`slack-action.key`, APR-013).
    SlackActionMac,
    /// Per-callee A2A bearers; reserved, not created in v0 (`a2a.key`).
    A2aBearer,
}

impl KeyPurpose {
    /// Every purpose.
    pub const ALL: [KeyPurpose; 12] = [
        Self::Attestation,
        Self::CheckpointSigning,
        Self::TlsCa,
        Self::ApiTls,
        Self::GateTls,
        Self::GatewayOperator,
        Self::OtlpAuth,
        Self::TokenHashing,
        Self::LocalPasswordHashing,
        Self::SecretSealing,
        Self::SlackActionMac,
        Self::A2aBearer,
    ];

    /// The one file that holds this purpose's key.
    pub const fn path(self) -> &'static str {
        match self {
            Self::Attestation => ATTEST_KEY,
            Self::CheckpointSigning => LEDGER_KEY,
            Self::TlsCa => CA_KEY,
            Self::ApiTls => API_TLS_KEY,
            Self::GateTls => GATE_TLS_KEY,
            Self::GatewayOperator => OPERATOR_KEY,
            Self::OtlpAuth => OTLP_TOKEN,
            Self::TokenHashing => TOKEN_PEPPER,
            Self::LocalPasswordHashing => LOCAL_PASSWORD_PEPPER,
            Self::SecretSealing => TOOLSECRETS_KEK,
            Self::SlackActionMac => SLACK_ACTION_KEY,
            Self::A2aBearer => A2A_KEY,
        }
    }

    /// The purpose of the key at `path`, if [`REGISTRY`] gives it one.
    pub fn of_path(path: &str) -> Option<KeyPurpose> {
        REGISTRY
            .iter()
            .find(|file| file.path == path)
            .and_then(|file| file.purpose)
    }
}

/// Fort's key directory (0700 `fort`).
pub const KEYS_DIR: &str = "/var/lib/fort/keys";
/// Fort's TLS leaf directory (0700 `fort`).
pub const TLS_DIR: &str = "/var/lib/fort/tls";
/// Attestation HMAC key (32 bytes, 0600).
pub const ATTEST_KEY: &str = "/var/lib/fort/keys/attest.key";
/// Ledger checkpoint signing seed (32 bytes, 0600).
pub const LEDGER_KEY: &str = "/var/lib/fort/keys/ledger.ed25519";
/// Ledger public key (0644).
pub const LEDGER_PUB: &str = "/var/lib/fort/keys/ledger.pub";
/// Retired ledger public keys, `<kid>.pub` (0644).
pub const LEDGER_PUB_DIR: &str = "/var/lib/fort/keys/ledger.pub.d";
/// Fort CA private key (0600).
pub const CA_KEY: &str = "/var/lib/fort/keys/ca.key";
/// Fort CA certificate (root 0644).
pub const CA_CERT: &str = "/etc/fort/ca.pem";
/// API TLS certificate.
pub const API_TLS_CERT: &str = "/var/lib/fort/tls/api.pem";
/// API TLS key (0600).
pub const API_TLS_KEY: &str = "/var/lib/fort/tls/api.key";
/// Gate TLS certificate.
pub const GATE_TLS_CERT: &str = "/var/lib/fort/tls/mcp-gate.pem";
/// Gate TLS key (0600).
pub const GATE_TLS_KEY: &str = "/var/lib/fort/tls/mcp-gate.key";
/// Gateway operator client certificate.
pub const OPERATOR_CERT: &str = "/var/lib/fort/keys/openshell-operator.pem";
/// Gateway operator client key (0600).
pub const OPERATOR_KEY: &str = "/var/lib/fort/keys/openshell-operator.key";
/// OTLP bearer token (0600).
pub const OTLP_TOKEN: &str = "/var/lib/fort/keys/otlp.token";
/// Local-token pepper (32 bytes, 0600; fixed path, not configurable).
pub const TOKEN_PEPPER: &str = "/var/lib/fort/keys/token.pepper";
/// Local-password hashing pepper. `fort up` creates it; only fortd with `auth.local.enabled`
/// reads it, and fortd never creates it (design/18 §2).
pub const LOCAL_PASSWORD_PEPPER: &str = "/var/lib/fort/keys/local-password.pepper";
/// Tool-secret KEK (32 bytes, 0600).
pub const TOOLSECRETS_KEK: &str = "/var/lib/fort/keys/toolsecrets.kek";
/// Slack action MAC key (32 bytes, 0600).
pub const SLACK_ACTION_KEY: &str = "/var/lib/fort/keys/slack-action.key";
/// Reserved A2A key (not created in v0).
pub const A2A_KEY: &str = "/var/lib/fort/keys/a2a.key";
/// Slack app-level token (0600 `fort`).
pub const SLACK_APP_TOKEN: &str = "/etc/fort/secrets/slack.app_token";
/// Slack bot token (0600 `fort`).
pub const SLACK_BOT_TOKEN: &str = "/etc/fort/secrets/slack.bot_token";
/// Gateway extension-JWT public key (root 0644); the gate and the interceptor read it.
pub const GATEWAY_JWT_PUBLIC: &str = "/etc/openshell/jwt/public.pem";
/// Gateway extension-JWT key id (root 0644).
pub const GATEWAY_JWT_KID: &str = "/etc/openshell/jwt/kid";
/// OpenShell PKI CA certificate (root 0644).
pub const OPENSHELL_CA_CERT: &str = "/etc/openshell/tls/ca.pem";
/// The gateway's listener certificate (root 0644).
pub const OPENSHELL_SERVER_CERT: &str = "/etc/openshell/tls/server.pem";
/// The gateway's listener key (`openshell` 0600; gateway-only).
pub const OPENSHELL_SERVER_KEY: &str = "/etc/openshell/tls/server.key";
/// The gateway's extension-JWT signing key (`openshell` 0600; gateway-only).
pub const GATEWAY_JWT_SIGNING: &str = "/etc/openshell/jwt/signing.pem";
/// A staged tool-secret KEK during `--rotate toolsecrets-kek` (fort 0600). While it exists no
/// loader may use `toolsecrets.kek` (owner decision D3 on PR #113).
pub const TOOLSECRETS_KEK_NEXT: &str = "/var/lib/fort/keys/toolsecrets.kek.next";

/// Who owns a key file or directory (design/11 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The `fort` user, which runs `fortd`.
    Fort,
    /// The `openshell` user, which runs the gateway.
    Openshell,
    /// `root`.
    Root,
}

/// What a key file holds, so an existing file can be checked without being replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// Exactly 32 random bytes.
    Secret32,
    /// 32 random bytes as unpadded base64url: exactly 43 characters.
    Token43,
    /// A raw 32-byte Ed25519 seed.
    Ed25519Seed,
    /// An Ed25519 public key as 64 lowercase hex characters and LF.
    PublicHex,
    /// A PKCS#8 PEM private key.
    PrivatePem,
    /// A PEM public key (SPKI).
    PublicPem,
    /// A PEM X.509 certificate.
    CertPem,
    /// A key id: 16 lowercase hex characters and LF.
    Kid,
}

/// One file `fort up` creates (or reserves), with its design/11 §3.3 owner and mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFile {
    /// Absolute path.
    pub path: &'static str,
    /// Owner and group.
    pub owner: Owner,
    /// Permission bits.
    pub mode: u32,
    /// What the file holds.
    pub kind: KeyKind,
    /// Its one purpose (SEC-010); `None` for public material and gateway-only keys.
    pub purpose: Option<KeyPurpose>,
    /// Whether `fort up` creates it in v0 (`a2a.key` is reserved, not created).
    pub created: bool,
}

/// A directory `fort up` creates for key files, with its owner and mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyDir {
    /// Absolute path.
    pub path: &'static str,
    /// Owner and group.
    pub owner: Owner,
    /// Permission bits.
    pub mode: u32,
}

const fn file(
    path: &'static str,
    owner: Owner,
    mode: u32,
    kind: KeyKind,
    purpose: Option<KeyPurpose>,
) -> KeyFile {
    KeyFile {
        path,
        owner,
        mode,
        kind,
        purpose,
        created: true,
    }
}

const fn secret(path: &'static str, kind: KeyKind, purpose: KeyPurpose) -> KeyFile {
    file(path, Owner::Fort, 0o600, kind, Some(purpose))
}

/// Every key, certificate and public-key file of design/11 §3.5, with its §3.3 owner and mode.
pub const REGISTRY: &[KeyFile] = &[
    secret(ATTEST_KEY, KeyKind::Secret32, KeyPurpose::Attestation),
    secret(
        SLACK_ACTION_KEY,
        KeyKind::Secret32,
        KeyPurpose::SlackActionMac,
    ),
    secret(TOKEN_PEPPER, KeyKind::Secret32, KeyPurpose::TokenHashing),
    secret(
        LOCAL_PASSWORD_PEPPER,
        KeyKind::Secret32,
        KeyPurpose::LocalPasswordHashing,
    ),
    secret(
        TOOLSECRETS_KEK,
        KeyKind::Secret32,
        KeyPurpose::SecretSealing,
    ),
    secret(OTLP_TOKEN, KeyKind::Token43, KeyPurpose::OtlpAuth),
    secret(
        LEDGER_KEY,
        KeyKind::Ed25519Seed,
        KeyPurpose::CheckpointSigning,
    ),
    file(LEDGER_PUB, Owner::Fort, 0o644, KeyKind::PublicHex, None),
    secret(CA_KEY, KeyKind::PrivatePem, KeyPurpose::TlsCa),
    file(CA_CERT, Owner::Root, 0o644, KeyKind::CertPem, None),
    secret(API_TLS_KEY, KeyKind::PrivatePem, KeyPurpose::ApiTls),
    file(API_TLS_CERT, Owner::Fort, 0o644, KeyKind::CertPem, None),
    secret(GATE_TLS_KEY, KeyKind::PrivatePem, KeyPurpose::GateTls),
    file(GATE_TLS_CERT, Owner::Fort, 0o644, KeyKind::CertPem, None),
    secret(
        OPERATOR_KEY,
        KeyKind::PrivatePem,
        KeyPurpose::GatewayOperator,
    ),
    file(OPERATOR_CERT, Owner::Fort, 0o644, KeyKind::CertPem, None),
    file(
        OPENSHELL_CA_CERT,
        Owner::Root,
        0o644,
        KeyKind::CertPem,
        None,
    ),
    file(
        OPENSHELL_SERVER_CERT,
        Owner::Root,
        0o644,
        KeyKind::CertPem,
        None,
    ),
    file(
        OPENSHELL_SERVER_KEY,
        Owner::Openshell,
        0o600,
        KeyKind::PrivatePem,
        None,
    ),
    file(
        GATEWAY_JWT_SIGNING,
        Owner::Openshell,
        0o600,
        KeyKind::PrivatePem,
        None,
    ),
    file(
        GATEWAY_JWT_PUBLIC,
        Owner::Root,
        0o644,
        KeyKind::PublicPem,
        None,
    ),
    file(GATEWAY_JWT_KID, Owner::Root, 0o644, KeyKind::Kid, None),
    KeyFile {
        created: false,
        ..secret(A2A_KEY, KeyKind::Secret32, KeyPurpose::A2aBearer)
    },
];

/// The directories key files live in, created before any key (design/11 §3.3). Their parents
/// (`/var/lib/fort`, `/etc/fort`, `/etc/openshell`) are `fort up`'s own (M15b).
pub const KEY_DIRS: &[KeyDir] = &[
    KeyDir {
        path: KEYS_DIR,
        owner: Owner::Fort,
        mode: 0o700,
    },
    KeyDir {
        path: TLS_DIR,
        owner: Owner::Fort,
        mode: 0o700,
    },
    KeyDir {
        path: LEDGER_PUB_DIR,
        owner: Owner::Fort,
        mode: 0o700,
    },
    KeyDir {
        path: "/etc/openshell/tls",
        owner: Owner::Root,
        mode: 0o755,
    },
    KeyDir {
        path: "/etc/openshell/jwt",
        owner: Owner::Root,
        mode: 0o755,
    },
];

/// Why a registry breaks SEC-010.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// A path is listed twice.
    #[error("key file {0} is listed twice")]
    DuplicatePath(&'static str),
    /// Two files share a purpose.
    #[error("key purpose {0:?} has more than one file")]
    DuplicatePurpose(KeyPurpose),
    /// A purpose has no file, or not the file [`KeyPurpose::path`] names.
    #[error("key purpose {0:?} is not held by its one file")]
    MissingPurpose(KeyPurpose),
}

/// Checks [`REGISTRY`] (SEC-010).
pub fn check_unique() -> Result<(), RegistryError> {
    check_registry(REGISTRY)
}

/// Checks `files`: no path twice, no purpose on two files, and every purpose on exactly the
/// file [`KeyPurpose::path`] names. A file has at most one purpose by construction.
pub fn check_registry(files: &[KeyFile]) -> Result<(), RegistryError> {
    for (i, a) in files.iter().enumerate() {
        for b in files.iter().skip(i + 1) {
            if a.path == b.path {
                return Err(RegistryError::DuplicatePath(a.path));
            }
            if let (Some(p), Some(q)) = (a.purpose, b.purpose)
                && p == q
            {
                return Err(RegistryError::DuplicatePurpose(p));
            }
        }
    }
    for purpose in KeyPurpose::ALL {
        let held = files
            .iter()
            .any(|f| f.purpose == Some(purpose) && f.path == purpose.path());
        if !held {
            return Err(RegistryError::MissingPurpose(purpose));
        }
    }
    Ok(())
}
