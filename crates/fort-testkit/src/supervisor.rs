//! `MockSupervisor`: drives the gate's middleware shell as OpenShell does (design/02 §13.3):
//! `Describe`, `ValidateConfig` and `EvaluateHttpRequest` over TLS, each carrying an extension
//! JWT (design/02 §2.4) that tests can bend claim by claim. `TestPki` makes the gate's CA and
//! leaf; `TokenMinter` holds the gateway's Ed25519 signing key and writes the `public.pem` and
//! `kid` files the shell reads.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use fort_core::TimestampMs;
pub use fort_openshell::middleware::testing::{
    Evaluation, Field, Gateway, Manifest, MiddlewareClient, Mutation, Outcome, RpcError, Validation,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Map, Value, json};

/// A setup failure.
#[derive(Debug, thiserror::Error)]
#[error("mock supervisor: {0}")]
pub struct MockError(String);

fn err(e: impl std::fmt::Display) -> MockError {
    MockError(e.to_string())
}

/// A private temporary directory, removed on drop.
#[derive(Debug)]
pub struct TempDir(PathBuf);

impl TempDir {
    /// A new empty directory under the system temp dir.
    pub fn new() -> Result<Self, MockError> {
        let dir = std::env::temp_dir().join(format!("fort-mock-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).map_err(err)?;
        Ok(Self(dir))
    }

    /// Its path.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A test CA and a `127.0.0.1` leaf, written as `mcp-gate.pem` / `mcp-gate.key`.
#[derive(Debug)]
pub struct TestPki {
    /// The CA certificate (what OpenShell trusts).
    pub ca_pem: String,
    /// The leaf certificate file.
    pub cert_path: PathBuf,
    /// The leaf key file.
    pub key_path: PathBuf,
}

impl TestPki {
    /// Makes the CA and leaf in `dir`.
    pub fn new(dir: &Path) -> Result<Self, MockError> {
        let ca_key = rcgen::KeyPair::generate().map_err(err)?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(err)?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).map_err(err)?;
        let leaf_key = rcgen::KeyPair::generate().map_err(err)?;
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .and_then(|p| p.signed_by(&leaf_key, &ca))
            .map_err(err)?;
        let cert_path = dir.join("mcp-gate.pem");
        let key_path = dir.join("mcp-gate.key");
        std::fs::write(&cert_path, leaf.pem()).map_err(err)?;
        std::fs::write(&key_path, leaf_key.serialize_pem()).map_err(err)?;
        Ok(Self {
            ca_pem: ca.pem(),
            cert_path,
            key_path,
        })
    }
}

/// The gateway's extension-JWT signing key (Ed25519) and its id.
pub struct TokenMinter {
    kid: String,
    signing: EncodingKey,
    public_pem: String,
}

impl std::fmt::Debug for TokenMinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenMinter")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl TokenMinter {
    /// A fresh key with id `kid`.
    pub fn new(kid: &str) -> Result<Self, MockError> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(err)?;
        let signing = EncodingKey::from_ed_pem(key.serialize_pem().as_bytes()).map_err(err)?;
        Ok(Self {
            kid: kid.to_owned(),
            signing,
            public_pem: key.public_key_pem(),
        })
    }

    /// The installed gateway key: an Ed25519 PKCS#8 `signing_pem` with id `kid`, its public half
    /// derived. Any other key is refused; neither error carries the key.
    pub fn from_pem(kid: &str, signing_pem: &[u8]) -> Result<Self, MockError> {
        let refused = |what: &str| MockError(format!("the signing key is {what}"));
        let text = std::str::from_utf8(signing_pem).map_err(|_| refused("not UTF-8"))?;
        let key = rcgen::KeyPair::from_pem(text).map_err(|_| refused("not a PKCS#8 PEM"))?;
        if key.algorithm() != &rcgen::PKCS_ED25519 {
            return Err(refused("not Ed25519"));
        }
        let signing =
            EncodingKey::from_ed_pem(signing_pem).map_err(|_| refused("not an Ed25519 PEM"))?;
        Ok(Self {
            kid: kid.to_owned(),
            signing,
            public_pem: key.public_key_pem(),
        })
    }

    /// Its id.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Writes `public.pem` and `kid` into `dir`; returns their paths.
    pub fn write_files(&self, dir: &Path) -> Result<(PathBuf, PathBuf), MockError> {
        let pem = dir.join("public.pem");
        let kid = dir.join("kid");
        std::fs::write(&pem, &self.public_pem).map_err(err)?;
        std::fs::write(&kid, format!("{}\n", self.kid)).map_err(err)?;
        Ok((pem, kid))
    }

    /// Signs `claims` with this key, under `header` (normally [`Claims::header`]).
    pub fn sign(&self, header: &Header, claims: &Map<String, Value>) -> Result<String, MockError> {
        jsonwebtoken::encode(header, claims, &self.signing).map_err(err)
    }
}

/// An extension JWT, claim by claim, as OpenShell mints it (spike fixture
/// `extension-jwt/middleware-*-caller.json`); every field can be bent for negative tests.
#[derive(Clone, Debug)]
pub struct Claims {
    /// Header `typ`.
    pub typ: Option<String>,
    /// Header `kid`; `None` uses the minter's.
    pub kid: Option<String>,
    /// All claims, `sandbox_id` included when present.
    pub body: Map<String, Value>,
}

impl Claims {
    /// A supervisor token for `sandbox` issued at `now` for 15 minutes.
    pub fn supervisor(sandbox: &str, now: TimestampMs) -> Self {
        let iat = now.as_millis().div_euclid(1000);
        let body = json!({
            "iss": "openshell-gateway:fort",
            "aud": "urn:openshell:extension:middleware:fort-mcp",
            "sub": format!("spiffe://openshell/sandbox/{sandbox}"),
            "iat": iat,
            "exp": iat + 900,
            "jti": "4e1f2b2c-0000-4000-8000-000000000000",
            "caller_kind": "supervisor",
            "sandbox_id": sandbox,
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        Self {
            typ: Some("openshell-ext+jwt".into()),
            kid: None,
            body,
        }
    }

    /// A gateway token issued at `now`.
    pub fn gateway(now: TimestampMs) -> Self {
        let mut c = Self::supervisor("", now);
        c.body.remove("sandbox_id");
        c.set("sub", json!("openshell-gateway:fort"));
        c.set("caller_kind", json!("gateway"));
        c
    }

    /// Sets (or adds) one claim.
    pub fn set(&mut self, k: &str, v: Value) -> &mut Self {
        self.body.insert(k.into(), v);
        self
    }

    /// The `EdDSA` header with this `typ` and `kid`.
    pub fn header(&self, minter: &TokenMinter) -> Header {
        let mut h = Header::new(Algorithm::EdDSA);
        h.typ.clone_from(&self.typ);
        h.kid = Some(self.kid.clone().unwrap_or_else(|| minter.kid.clone()));
        h
    }
}

/// OpenShell's supervisor (and gateway), talking to a running shell.
pub struct MockSupervisor {
    /// The client, for calls with any token or metadata.
    pub client: MiddlewareClient,
    minter: TokenMinter,
}

impl MockSupervisor {
    /// Connects to the shell at `addr`, trusting `pki`'s CA; tokens are signed by `minter`.
    pub async fn connect(
        addr: SocketAddr,
        pki: &TestPki,
        minter: TokenMinter,
    ) -> Result<Self, MockError> {
        Self::connect_ca(addr, &pki.ca_pem, minter).await
    }

    /// Connects to the shell at `addr`, trusting `ca_pem` (an installed CA); tokens are signed
    /// by `minter`.
    pub async fn connect_ca(
        addr: SocketAddr,
        ca_pem: &str,
        minter: TokenMinter,
    ) -> Result<Self, MockError> {
        let client = MiddlewareClient::connect(addr, ca_pem)
            .await
            .map_err(|e| MockError(e.message))?;
        Ok(Self { client, minter })
    }

    /// The signing key.
    pub fn minter(&self) -> &TokenMinter {
        &self.minter
    }

    /// Signs `claims` (`EdDSA`).
    pub fn token(&self, claims: &Claims) -> Result<String, MockError> {
        self.minter.sign(&claims.header(&self.minter), &claims.body)
    }

    /// `Describe` with a valid gateway token and well-formed gateway metadata.
    pub async fn describe(&mut self, now: TimestampMs) -> Result<Manifest, RpcError> {
        let token = self.token(&Claims::gateway(now)).map_err(mock_rpc)?;
        self.client
            .describe(Some(&token), Some(&contract_gateway()))
            .await
    }

    /// `EvaluateHttpRequest` with a valid supervisor token for the request's sandbox.
    pub async fn evaluate(
        &mut self,
        e: &Evaluation,
        now: TimestampMs,
    ) -> Result<Outcome, RpcError> {
        let token = self
            .token(&Claims::supervisor(&e.sandbox_id, now))
            .map_err(mock_rpc)?;
        self.client.evaluate(Some(&token), e).await
    }
}

fn mock_rpc(e: MockError) -> RpcError {
    RpcError {
        code: "Internal".into(),
        message: e.0,
    }
}

/// Gateway metadata advertising protocol 1.0 and the contract capability.
pub fn contract_gateway() -> Gateway {
    let cap = "openshell.supervisor-middleware.contract".to_owned();
    Gateway {
        protocol: (1, 0),
        supported: vec![cap.clone()],
        required: vec![cap],
    }
}

/// A valid entry config (`kind: mcp`).
pub fn entry(agent: &str, generation: u32, bundle_hash: &str) -> BTreeMap<String, Field> {
    BTreeMap::from([
        ("agent_id".to_owned(), Field::Str(agent.into())),
        ("generation".to_owned(), Field::Num(f64::from(generation))),
        ("bundle_hash".to_owned(), Field::Str(bundle_hash.into())),
        ("kind".to_owned(), Field::Str("mcp".into())),
    ])
}

/// A `tools/call` POST to `/tools/ops/mcp` from `sandbox`, with `config`.
pub fn tool_call(sandbox: &str, config: BTreeMap<String, Field>) -> Evaluation {
    Evaluation {
        pre_credentials: true,
        request_id: "req-1".into(),
        sandbox_id: sandbox.into(),
        sandbox: "agent-a".into(),
        workspace: "default".into(),
        config,
        scheme: "http".into(),
        host: "Host.OpenShell.Internal".into(),
        port: 7450,
        method: "post".into(),
        path: "/tools/ops/mcp".into(),
        query: String::new(),
        headers: vec![("content-type".into(), "application/json".into())],
        body: br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}"#.to_vec(),
        middleware_name: "fort-mcp".into(),
    }
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;
