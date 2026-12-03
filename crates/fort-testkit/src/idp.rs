//! A fake OIDC IdP (design/05 §7): discovery, JWKS, token minting, key rotation and an offline
//! switch, on plain `http` at `127.0.0.1:0` (or `https`, [`FakeIdp::start_tls`]).
//!
//! M07a1 builds this file. The device-authorisation and token endpoints are M07a2's
//! (`idp/device.rs`), merged into [`FakeIdp`]'s router (build-plan §2.3). The authorization
//! endpoint and code grant are M22a's (`idp/code.rs`).

mod code;
mod device;

pub use code::{CodeNonce, TokenHold};
pub use device::TokenFault;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{ServerConfig, crypto};

/// Why the fake IdP could not start or sign.
#[derive(thiserror::Error, Debug)]
pub enum IdpError {
    /// Binding or serving the listener failed.
    #[error("fake IdP listener: {0}")]
    Io(#[from] std::io::Error),
    /// Key generation failed.
    #[error("fake IdP key: {0}")]
    Key(String),
    /// Signing failed.
    #[error("fake IdP signing: {0}")]
    Sign(#[from] jsonwebtoken::errors::Error),
}

/// One RSA signing key and its public JWK.
struct SigningKey {
    kid: String,
    enc: EncodingKey,
    public_der: Vec<u8>,
    jwk: Jwk,
}

impl SigningKey {
    fn generate(kid: String) -> Result<Self, IdpError> {
        let pair =
            rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                .map_err(|e| IdpError::Key(e.to_string()))?;
        let enc = EncodingKey::from_rsa_pem(pair.serialize_pem().as_bytes())?;
        let mut jwk = Jwk::from_encoding_key(&enc, Algorithm::RS256)?;
        jwk.common.key_id = Some(kid.clone());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        jwk.common.key_algorithm = Some(KeyAlgorithm::RS256);
        Ok(Self {
            kid,
            enc,
            public_der: pair.public_key_raw().to_vec(),
            jwk,
        })
    }
}

/// What the routes read and the controls change.
pub(crate) struct IdpState {
    pub(crate) issuer: String,
    published: Vec<Arc<SigningKey>>,
    current: Arc<SigningKey>,
    unpublished: Arc<SigningKey>,
    pub(crate) offline: bool,
    max_age: Option<u64>,
    discovery: Option<Value>,
    jwks_padding: usize,
    jwks_fetches: u32,
    discovery_fetches: u32,
    next_kid: u32,
    device: device::Flows,
    code: code::Codes,
}

pub(crate) type Shared = Arc<Mutex<IdpState>>;

pub(crate) fn lock(s: &Shared) -> MutexGuard<'_, IdpState> {
    s.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running fake IdP. Dropping it stops the server.
pub struct FakeIdp {
    addr: SocketAddr,
    state: Shared,
    task: JoinHandle<()>,
}

impl Drop for FakeIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A certificate chain and its key for [`FakeIdp::start_tls`].
#[derive(Clone)]
pub struct TlsConfig {
    chain: Vec<Vec<u8>>,
    key_der: Vec<u8>,
}

impl std::fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConfig").finish_non_exhaustive()
    }
}

impl TlsConfig {
    /// A test CA and a leaf naming `127.0.0.1` and every `hosts` entry; also returns the CA as
    /// PEM, which a client (or the OS trust store, for one run) trusts.
    pub fn generate(hosts: &[String]) -> Result<(Self, String), IdpError> {
        let key_err = |e: rcgen::Error| IdpError::Key(e.to_string());
        let ca_key = rcgen::KeyPair::generate().map_err(key_err)?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(key_err)?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).map_err(key_err)?;
        let mut names = hosts.to_vec();
        names.push("127.0.0.1".into());
        let leaf_key = rcgen::KeyPair::generate().map_err(key_err)?;
        let leaf = rcgen::CertificateParams::new(names)
            .and_then(|p| p.signed_by(&leaf_key, &ca))
            .map_err(key_err)?;
        let config = Self {
            chain: vec![leaf.der().to_vec(), ca.der().to_vec()],
            key_der: leaf_key.serialize_der(),
        };
        Ok((config, ca.pem()))
    }

    /// The CA certificate, DER.
    pub fn ca_der(&self) -> &[u8] {
        self.chain.last().map_or(&[], Vec::as_slice)
    }

    fn acceptor(&self) -> Result<TlsAcceptor, IdpError> {
        let chain = self
            .chain
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let mut tls =
            ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| IdpError::Key(e.to_string()))?
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .map_err(|e| IdpError::Key(e.to_string()))?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(tls)))
    }
}

impl FakeIdp {
    /// Starts the IdP with one published RS256 key (`kid` `k1`).
    pub async fn start() -> Result<Self, IdpError> {
        Self::bind(None).await
    }

    /// The same IdP over TLS with the given certificate: the same endpoints, and the issuer
    /// `https://127.0.0.1:<port>` (`fort up` accepts only an `https` issuer; M18a Q5).
    pub async fn start_tls(tls: &TlsConfig) -> Result<Self, IdpError> {
        Self::bind(Some(tls.acceptor()?)).await
    }

    async fn bind(tls: Option<TlsAcceptor>) -> Result<Self, IdpError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let scheme = if tls.is_some() { "https" } else { "http" };
        let current = Arc::new(SigningKey::generate("k1".into())?);
        let state = Arc::new(Mutex::new(IdpState {
            issuer: format!("{scheme}://{addr}"),
            published: vec![current.clone()],
            current,
            unpublished: Arc::new(SigningKey::generate("unpublished".into())?),
            offline: false,
            max_age: None,
            discovery: None,
            jwks_padding: 0,
            jwks_fetches: 0,
            discovery_fetches: 0,
            next_kid: 2,
            device: device::Flows::default(),
            code: code::Codes::default(),
        }));
        let app = router(state.clone());
        let task = tokio::spawn(async move {
            // The server ends only when the task is aborted.
            match tls {
                None => {
                    let _ = axum::serve(listener, app).await;
                }
                Some(acceptor) => {
                    let tls = crate::model_server::TlsListener {
                        tcp: listener,
                        acceptor,
                    };
                    let _ = axum::serve(tls, app).await;
                }
            }
        });
        Ok(Self { addr, state, task })
    }

    /// The exact `iss` value: `http://127.0.0.1:<port>`, no trailing slash.
    pub fn issuer(&self) -> String {
        lock(&self.state).issuer.clone()
    }

    /// The listening address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Claims that validate for audience `fort`: `iat = now_s`, one hour of life, groups `sre`.
    pub fn valid_claims(&self, sub: &str, now_s: i64) -> Value {
        json!({
            "iss": self.issuer(), "aud": "fort", "sub": sub, "iat": now_s, "exp": now_s + 3600,
            "email": format!("{sub}@example.com"), "groups": ["sre"],
        })
    }

    /// Signs `claims` with the current key (RS256, its `kid`).
    pub fn mint(&self, claims: &Value) -> Result<String, IdpError> {
        let key = lock(&self.state).current.clone();
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some(key.kid.clone());
        Ok(jsonwebtoken::encode(&h, claims, &key.enc)?)
    }

    /// Signs `claims` with the current key under a caller-built header (any RSA `alg`, any or no
    /// `kid`, any `typ`).
    pub fn mint_with(&self, header: &Header, claims: &Value) -> Result<String, IdpError> {
        let key = lock(&self.state).current.clone();
        Ok(jsonwebtoken::encode(header, claims, &key.enc)?)
    }

    /// Signs with a key the JWKS never publishes (`kid` `unpublished`; design/05 A-06).
    pub fn sign_with_unpublished(&self, claims: &Value) -> Result<String, IdpError> {
        let key = lock(&self.state).unpublished.clone();
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some(key.kid.clone());
        Ok(jsonwebtoken::encode(&h, claims, &key.enc)?)
    }

    /// An `HS256` token whose HMAC key is the current RSA public key's DER bytes: the algorithm
    /// confusion attack (design/05 A-04).
    pub fn mint_hs256_with_public_key(&self, claims: &Value) -> Result<String, IdpError> {
        let key = lock(&self.state).current.clone();
        let mut h = Header::new(Algorithm::HS256);
        h.kid = Some(key.kid.clone());
        let secret = EncodingKey::from_secret(&key.public_der);
        Ok(jsonwebtoken::encode(&h, claims, &secret)?)
    }

    /// An unsigned token with this exact header JSON and an empty signature (e.g. `alg: none`).
    pub fn mint_unsigned(header: &Value, claims: &Value) -> String {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.", part(header), part(claims))
    }

    /// Generates a new key, makes it current and publishes it **alone**: the previous key
    /// leaves the JWKS. Returns the new `kid`.
    pub fn rotate(&self) -> Result<String, IdpError> {
        let kid = {
            let mut s = lock(&self.state);
            s.next_kid += 1;
            format!("k{}", s.next_kid - 1)
        };
        let key = Arc::new(SigningKey::generate(kid.clone())?);
        let mut s = lock(&self.state);
        s.published = vec![key.clone()];
        s.current = key;
        Ok(kid)
    }

    /// Every endpoint answers 503 while offline.
    pub fn set_offline(&self, offline: bool) {
        lock(&self.state).offline = offline;
    }

    /// The JWKS's `Cache-Control: max-age`, or none.
    pub fn set_cache_max_age(&self, secs: Option<u64>) {
        lock(&self.state).max_age = secs;
    }

    /// Serves this discovery document instead of the real one (`None` restores it).
    pub fn set_discovery(&self, doc: Option<Value>) {
        lock(&self.state).discovery = doc;
    }

    /// Pads the JWKS response with an extra member of `bytes` bytes.
    pub fn set_jwks_padding(&self, bytes: usize) {
        lock(&self.state).jwks_padding = bytes;
    }

    /// Discovery requests served so far (offline ones included).
    pub fn discovery_fetches(&self) -> u32 {
        lock(&self.state).discovery_fetches
    }

    /// JWKS requests served so far (offline ones included).
    pub fn jwks_fetches(&self) -> u32 {
        lock(&self.state).jwks_fetches
    }

    /// The person `sub` approves the device flow with this user code; false if there is none.
    pub fn approve(&self, user_code: &str, sub: &str) -> bool {
        lock(&self.state).device.decide(user_code, Some(sub))
    }

    /// The person denies the device flow with this user code; false if there is none.
    pub fn deny(&self, user_code: &str) -> bool {
        lock(&self.state).device.decide(user_code, None)
    }

    /// ID tokens leave out `nonce` (an IdP that ignores it on the device endpoint).
    pub fn set_omit_nonce(&self, omit: bool) {
        lock(&self.state).device.omit_nonce = omit;
    }

    /// Device-flow ID tokens carry `fault` from now on (`None` clears it).
    pub fn set_token_fault(&self, fault: Option<TokenFault>) {
        lock(&self.state).device.fault = fault;
    }

    /// ID tokens leave out `auth_time`.
    pub fn set_omit_auth_time(&self, omit: bool) {
        lock(&self.state).device.omit_auth_time = omit;
    }

    /// Moves the IdP's clock forward: device-flow expiry and the `iat`/`exp`/`auth_time` it issues.
    pub fn advance(&self, d: std::time::Duration) {
        let mut s = lock(&self.state);
        s.device.ahead = s.device.ahead.saturating_add(d);
    }

    /// `expires_in` of device flows started from now on (default 600 s).
    pub fn set_device_expires_in(&self, secs: u64) {
        lock(&self.state).device.expires_in = secs;
    }

    /// The parameters of the last `POST /device` (e.g. `nonce`, `max_age`).
    pub fn last_device_request(&self) -> Option<BTreeMap<String, String>> {
        lock(&self.state).device.last_request.clone()
    }

    /// Client ids allowed at `/authorize` and in the code grant (default `["fort"]`).
    pub fn set_code_clients(&self, clients: &[&str]) {
        lock(&self.state).code.clients = clients.iter().map(|&c| c.to_owned()).collect();
    }

    /// Sticky: with `Some(sub)`, `/authorize` redirects with a code for `sub`; with `None` (the
    /// default), with `error=access_denied`.
    pub fn set_login_subject(&self, sub: Option<&str>) {
        lock(&self.state).code.login_subject = sub.map(str::to_owned);
    }

    /// The query parameters of the last `GET /authorize`.
    pub fn last_authorize_request(&self) -> Option<BTreeMap<String, String>> {
        lock(&self.state).code.last_authorize.clone()
    }

    /// The form parameters of the last `POST /token`, of any grant.
    pub fn last_token_request(&self) -> Option<BTreeMap<String, String>> {
        lock(&self.state).code.last_token.clone()
    }

    /// `client`'s code and refresh grants need `client_secret == secret` from now on.
    pub fn require_client_secret(&self, client: &str, secret: &str) {
        let mut s = lock(&self.state);
        s.code.secrets.insert(client.to_owned(), secret.to_owned());
    }

    /// `aud` of the access tokens the code and refresh grants issue (`None`: the client id).
    pub fn set_access_audience(&self, aud: Option<Value>) {
        lock(&self.state).code.access_aud = aud;
    }

    /// `aud` of the code grant's ID tokens (`None`: the client id). `azp` is the client id.
    pub fn set_code_id_token_aud(&self, aud: Option<Value>) {
        lock(&self.state).code.id_token_aud = aud;
    }

    /// The `nonce` of the code grant's ID tokens (default [`CodeNonce::Echo`]).
    pub fn set_code_nonce(&self, mode: CodeNonce) {
        lock(&self.state).code.nonce = mode;
    }

    /// `exp − iat` of the code and refresh grants' ID and access tokens (default 3600 s).
    pub fn set_code_token_ttl(&self, secs: u64) {
        lock(&self.state).code.ttl = secs;
    }

    /// The next refresh of a code-grant refresh token answers 400 `invalid_grant`.
    pub fn fail_next_refresh(&self) {
        lock(&self.state).code.fail_next_refresh = true;
    }

    /// Refresh replies for code-grant refresh tokens carry no `id_token`.
    pub fn set_refresh_omit_id_token(&self, omit: bool) {
        lock(&self.state).code.refresh_omit_id_token = omit;
    }

    /// `POST /token` requests wait until the returned hold is released or dropped.
    pub fn hold_token_requests(&self) -> TokenHold {
        let (hold, inner) = TokenHold::new();
        lock(&self.state).code.hold = Some(inner);
        hold
    }
}

/// The IdP's routes; M07a2 merges its device and token routes here.
fn router(state: Shared) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route(
            "/moved",
            get(|| async { axum::response::Redirect::temporary("/jwks") }),
        )
        .merge(device::routes())
        .merge(code::routes())
        .with_state(state)
}

fn offline() -> Response {
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

async fn discovery(State(state): State<Shared>) -> Response {
    let mut s = lock(&state);
    s.discovery_fetches += 1;
    if s.offline {
        return offline();
    }
    let doc = s.discovery.clone().unwrap_or_else(|| {
        json!({
            "issuer": s.issuer, "jwks_uri": format!("{}/jwks", s.issuer),
            "authorization_endpoint": format!("{}/authorize", s.issuer),
            "device_authorization_endpoint": format!("{}/device", s.issuer),
            "token_endpoint": format!("{}/token", s.issuer),
        })
    });
    axum::Json(doc).into_response()
}

async fn jwks(State(state): State<Shared>) -> Response {
    let mut s = lock(&state);
    s.jwks_fetches += 1;
    if s.offline {
        return offline();
    }
    let keys: Vec<Jwk> = s.published.iter().map(|k| k.jwk.clone()).collect();
    let mut set = json!({ "keys": keys });
    if let (true, Some(o)) = (s.jwks_padding > 0, set.as_object_mut()) {
        o.insert("padding".into(), Value::String("x".repeat(s.jwks_padding)));
    }
    let mut resp = axum::Json(set).into_response();
    if let Some(age) = s.max_age
        && let Ok(v) = HeaderValue::from_str(&format!("public, max-age={age}"))
    {
        resp.headers_mut().insert(header::CACHE_CONTROL, v);
    }
    resp
}

#[cfg(test)]
#[path = "idp_tests.rs"]
mod tests;
