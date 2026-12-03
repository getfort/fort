//! The console's calls to its IdP (design/17 §3.1 steps 1, 4 and §3.2 refresh): discovery for
//! the authorization and token endpoints, the code exchange and the refresh grant. HTTPS with
//! the OS trust store, `console.oidc.http_timeout`, no redirects, bodies capped at 64 KiB. No IdP
//! response text is ever kept, logged or shown.

use std::path::Path;
use std::time::Duration;

use openidconnect::reqwest;
use serde_json::{Map, Value};
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::ConsoleError;

/// Largest IdP response accepted.
const MAX_BODY: usize = 64 * 1024;

/// The OS CA bundle on Ubuntu 24.04.
const OS_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The IdP did not answer usefully. Never carries response text.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("IdP unavailable")]
pub(crate) struct IdpUnavailable;

/// The endpoints the console uses.
#[derive(Clone, Debug)]
pub(crate) struct Endpoints {
    /// `authorization_endpoint`.
    pub(crate) authorize: String,
    /// `token_endpoint`.
    pub(crate) token: String,
}

/// A token endpoint reply. Every field is optional here; each caller requires what it needs.
/// No `Debug`: it holds tokens.
#[derive(Default)]
#[expect(
    clippy::struct_field_names,
    reason = "the OAuth 2.0 response field names"
)]
pub(crate) struct TokenSet {
    pub(crate) id_token: Option<Zeroizing<String>>,
    pub(crate) access_token: Option<Zeroizing<String>>,
    pub(crate) refresh_token: Option<Zeroizing<String>>,
}

/// One issuer's HTTP client.
pub(crate) struct IdpClient {
    http: reqwest::Client,
    issuer: String,
    allow_insecure_http: bool,
    client_id: String,
    client_secret: Option<Zeroizing<String>>,
    endpoints: Mutex<Option<Endpoints>>,
}

impl std::fmt::Debug for IdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdpClient")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn load_roots(path: &Path) -> Result<Vec<reqwest::Certificate>, ConsoleError> {
    let pem = std::fs::read(path).map_err(|_| ConsoleError::Idp("trust store unreadable"))?;
    match reqwest::Certificate::from_pem_bundle(&pem) {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        _ => Err(ConsoleError::Idp("trust store invalid")),
    }
}

/// `SSL_CERT_FILE`, else the OS bundle, else the built-in roots; a broken bundle is an error
/// (it never widens trust), as fort-authn loads them.
fn system_roots() -> Result<Option<Vec<reqwest::Certificate>>, ConsoleError> {
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        return load_roots(Path::new(&path)).map(Some);
    }
    match Path::new(OS_BUNDLE).try_exists() {
        Ok(true) => load_roots(Path::new(OS_BUNDLE)).map(Some),
        Ok(false) => Ok(None),
        Err(_) => Err(ConsoleError::Idp("trust store unreadable")),
    }
}

impl IdpClient {
    /// A client for `issuer`, authenticating as `client_id` (with `client_secret` if set).
    pub(crate) fn new(
        issuer: &str,
        allow_insecure_http: bool,
        timeout: Duration,
        client_id: String,
        client_secret: Option<Zeroizing<String>>,
    ) -> Result<Self, ConsoleError> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(timeout)
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!allow_insecure_http);
        if let Some(roots) = system_roots()? {
            b = roots
                .into_iter()
                .fold(b.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let http = b.build().map_err(|_| ConsoleError::Idp("HTTP client"))?;
        Ok(Self {
            http,
            issuer: issuer.to_owned(),
            allow_insecure_http,
            client_id,
            client_secret,
            endpoints: Mutex::new(None),
        })
    }

    /// An endpoint URL Fort may call: `https`, or `http` to a loopback host when the issuer
    /// allows insecure HTTP (development and tests).
    fn url_ok(&self, url: &str) -> bool {
        let Ok(u) = reqwest::Url::parse(url) else {
            return false;
        };
        match u.scheme() {
            "https" => true,
            "http" => {
                self.allow_insecure_http
                    && matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
            }
            _ => false,
        }
    }

    async fn read_json(resp: reqwest::Response) -> Result<Map<String, Value>, IdpUnavailable> {
        if resp.status() != reqwest::StatusCode::OK {
            return Err(IdpUnavailable);
        }
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| IdpUnavailable)? {
            if body.len().saturating_add(chunk.len()) > MAX_BODY {
                return Err(IdpUnavailable);
            }
            body.extend_from_slice(&chunk);
        }
        let body = Zeroizing::new(body);
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(m)) => Ok(m),
            _ => Err(IdpUnavailable),
        }
    }

    fn cached(&self) -> std::sync::MutexGuard<'_, Option<Endpoints>> {
        self.endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The authorization and token endpoints, discovered once and then cached.
    pub(crate) async fn endpoints(&self) -> Result<Endpoints, IdpUnavailable> {
        // The lock is never held across the network: concurrent sign-ins behind a slow IdP
        // each wait on their own request, bounded by the timeout.
        if let Some(e) = self.cached().clone() {
            return Ok(e);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| IdpUnavailable)?;
        let doc = Self::read_json(resp).await?;
        let text = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_owned);
        if text("issuer").as_deref() != Some(self.issuer.as_str()) {
            return Err(IdpUnavailable);
        }
        let (Some(authorize), Some(token)) =
            (text("authorization_endpoint"), text("token_endpoint"))
        else {
            return Err(IdpUnavailable);
        };
        if !self.url_ok(&authorize) || !self.url_ok(&token) {
            return Err(IdpUnavailable);
        }
        let e = Endpoints { authorize, token };
        *self.cached() = Some(e.clone());
        Ok(e)
    }

    async fn token_request(&self, mut form: Vec<(&str, &str)>) -> Result<TokenSet, IdpUnavailable> {
        let token = self.endpoints().await?.token;
        form.push(("client_id", self.client_id.as_str()));
        if let Some(secret) = self.client_secret.as_deref() {
            form.push(("client_secret", secret.as_str()));
        }
        let resp = self
            .http
            .post(token)
            .form(&form)
            .send()
            .await
            .map_err(|_| IdpUnavailable)?;
        let doc = Self::read_json(resp).await?;
        let take = |k: &str| {
            doc.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_owned()))
        };
        Ok(TokenSet {
            id_token: take("id_token"),
            access_token: take("access_token"),
            refresh_token: take("refresh_token"),
        })
    }

    /// The authorization-code grant with the PKCE verifier (§3.1 step 4). No retry.
    pub(crate) async fn exchange_code(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<TokenSet, IdpUnavailable> {
        self.token_request(vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
        .await
    }

    /// The refresh-token grant (§3.2).
    pub(crate) async fn refresh(&self, refresh_token: &str) -> Result<TokenSet, IdpUnavailable> {
        self.token_request(vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
    }
}
