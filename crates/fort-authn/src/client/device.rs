//! [`DeviceLogin`]: the OIDC device flow from the CLI (RFC 8628; design/05 §2.3 steps 3–6).
//! The caller does steps 1–2 (TLS, `GetAuthConfig`) and 7 (`WhoAmI`, then
//! [`DeviceTokens::into_credential`] and [`super::CredentialStore::save`]). IdP requests are
//! HTTPS only (loopback `http` only for a loopback `http` issuer), follow no redirects, time out
//! after 10 s and read at most 64 KiB. The device code and tokens never reach a log or an error.

use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::identity::PrincipalId;
use openidconnect::reqwest;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tokio::time::{Instant, sleep};
use zeroize::Zeroizing;

use super::{ClientError, Credential};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BODY: usize = 64 * 1024;
/// RFC 8628 §3.2's default polling interval.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
/// design/05 §2.3: never wait longer than this, whatever `expires_in` says.
const MAX_WAIT: Duration = Duration::from_mins(15);
/// RFC 8628 §3.5: `slow_down` adds 5 s.
const SLOW_DOWN: Duration = Duration::from_secs(5);

/// Which token the daemon accepts as the bearer (`auth.oidc.issuers[].bearer`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BearerKind {
    /// The ID token (the v0 default, design/05 §9 `[decision]` 1).
    #[default]
    IdToken,
    /// The access token.
    AccessToken,
}

impl BearerKind {
    /// The config and credential-file spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdToken => "id_token",
            Self::AccessToken => "access_token",
        }
    }

    /// From [`Self::as_str`]'s spelling.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "id_token" => Some(Self::IdToken),
            "access_token" => Some(Self::AccessToken),
            _ => None,
        }
    }
}

/// The issuer to sign in with, from `GetAuthConfig`'s `AuthIssuer` (plus the bearer kind, which
/// `AuthIssuer` does not carry yet: SPA-317).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginIssuer {
    /// The configured handle (`corp`).
    pub name: String,
    /// Exact `iss`.
    pub issuer: String,
    /// The public client id.
    pub client_id: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// Which token is the bearer.
    pub bearer: BearerKind,
}

fn idp(what: impl Into<String>) -> ClientError {
    ClientError::Idp { what: what.into() }
}

/// An OAuth error code as it may be shown: `[a-z0-9_]`, at most 40 characters.
pub(crate) fn code_shown(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
        .take(40)
        .collect()
}

/// The OS CA bundle on Debian and Ubuntu.
const OS_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The trust roots for IdP requests, as the daemon's IdP client picks them: `SSL_CERT_FILE` if
/// set, else the OS bundle if present, else (`None`) the built-in roots. A bundle that is set or
/// present but unusable is an error: it never widens trust to the built-in roots (fail closed).
pub(crate) fn system_roots() -> Result<Option<Vec<reqwest::Certificate>>, ClientError> {
    let path = match std::env::var_os("SSL_CERT_FILE") {
        Some(p) => std::path::PathBuf::from(p),
        None => match std::path::Path::new(OS_BUNDLE).try_exists() {
            Ok(true) => OS_BUNDLE.into(),
            Ok(false) => return Ok(None),
            Err(_) => return Err(idp(format!("cannot read {OS_BUNDLE}"))),
        },
    };
    load_roots(&path).map(Some)
}

pub(crate) fn load_roots(path: &std::path::Path) -> Result<Vec<reqwest::Certificate>, ClientError> {
    let bad = || idp(format!("unusable CA bundle {}", path.display()));
    let pem = std::fs::read(path).map_err(|_| bad())?;
    match reqwest::Certificate::from_pem_bundle(&pem) {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        _ => Err(bad()),
    }
}

/// The HTTP client for one issuer.
#[derive(Clone, Debug)]
pub(crate) struct IdpHttp {
    http: reqwest::Client,
    issuer: String,
    loopback_http: bool,
}

fn is_loopback(u: &reqwest::Url) -> bool {
    matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
}

impl IdpHttp {
    pub(crate) fn new(issuer: &str) -> Result<Self, ClientError> {
        let u = reqwest::Url::parse(issuer).map_err(|_| idp("issuer is not a URL"))?;
        let loopback_http = u.scheme() == "http" && is_loopback(&u);
        if u.scheme() != "https" && !loopback_http {
            return Err(idp("issuer must use https"));
        }
        let mut b = reqwest::Client::builder()
            .connect_timeout(HTTP_TIMEOUT)
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!loopback_http);
        if let Some(roots) = system_roots()? {
            b = roots
                .into_iter()
                .fold(b.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let http = b.build().map_err(|_| idp("cannot build the HTTP client"))?;
        Ok(Self {
            http,
            issuer: issuer.to_owned(),
            loopback_http,
        })
    }

    pub(crate) fn url_allowed(&self, url: &str) -> bool {
        reqwest::Url::parse(url).is_ok_and(|u| match u.scheme() {
            "https" => true,
            "http" => self.loopback_http && is_loopback(&u),
            _ => false,
        })
    }

    async fn body(resp: reqwest::Response, what: &str) -> Result<Vec<u8>, ClientError> {
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| idp(what))? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(idp(format!("{what}: response too large")));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str, what: &str) -> Result<T, ClientError> {
        let resp = self.http.get(url).send().await.map_err(|_| idp(what))?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(idp(format!("{what}: HTTP {}", resp.status().as_u16())));
        }
        let body = Self::body(resp, what).await?;
        serde_json::from_slice(&body).map_err(|_| idp(format!("{what}: invalid response")))
    }

    /// `POST` a form: the JSON body on 200, `Err(code)` for an OAuth error answer (400/401).
    pub(crate) async fn post_form<T: DeserializeOwned>(
        &self,
        url: &str,
        form: &[(&str, &str)],
        what: &str,
    ) -> Result<Result<T, String>, ClientError> {
        #[derive(Deserialize)]
        struct OAuthError {
            error: String,
        }
        let resp = self
            .http
            .post(url)
            .form(form)
            .send()
            .await
            .map_err(|_| idp(what))?;
        let status = resp.status();
        let body = Self::body(resp, what).await?;
        let invalid = || idp(format!("{what}: invalid response"));
        match status.as_u16() {
            200 => serde_json::from_slice(&body).map(Ok).map_err(|_| invalid()),
            400 | 401 => serde_json::from_slice::<OAuthError>(&body)
                .map(|e| Err(e.error))
                .map_err(|_| invalid()),
            s => Err(idp(format!("{what}: HTTP {s}"))),
        }
    }

    /// Discovery: the `issuer` must match exactly and both endpoints be allowed URLs.
    pub(crate) async fn endpoints(&self) -> Result<Endpoints, ClientError> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            device_authorization_endpoint: Option<String>,
            token_endpoint: Option<String>,
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let d: Discovery = self.get_json(&url, "discovery").await?;
        if d.issuer != self.issuer {
            return Err(idp("discovery: issuer mismatch"));
        }
        let allowed = |u: Option<String>, what: &str| {
            u.filter(|u| self.url_allowed(u))
                .ok_or_else(|| idp(format!("discovery: no usable {what}")))
        };
        Ok(Endpoints {
            device: allowed(
                d.device_authorization_endpoint,
                "device_authorization_endpoint",
            )?,
            token: allowed(d.token_endpoint, "token_endpoint")?,
        })
    }
}

/// The two endpoints of the device flow.
#[derive(Clone, Debug)]
pub(crate) struct Endpoints {
    pub(crate) device: String,
    pub(crate) token: String,
}

/// A device-flow login for one issuer.
#[derive(Debug)]
pub struct DeviceLogin {
    issuer: LoginIssuer,
    http: IdpHttp,
}

impl DeviceLogin {
    /// A login against `issuer`; refused unless it is `https` (or loopback `http`).
    pub fn new(issuer: LoginIssuer) -> Result<Self, ClientError> {
        let http = IdpHttp::new(&issuer.issuer)?;
        Ok(Self { issuer, http })
    }

    /// Discovery and the device authorisation request (steps 3–4).
    pub async fn start(&self) -> Result<PendingLogin, ClientError> {
        #[derive(Deserialize)]
        struct DeviceAuth {
            device_code: String,
            user_code: String,
            #[serde(alias = "verification_url")]
            verification_uri: String,
            verification_uri_complete: Option<String>,
            expires_in: u64,
            interval: Option<u64>,
        }
        let ep = self.http.endpoints().await?;
        let scope = self.issuer.scopes.join(" ");
        let form = [
            ("client_id", self.issuer.client_id.as_str()),
            ("scope", &scope),
        ];
        let d: DeviceAuth = self
            .http
            .post_form(&ep.device, &form, "device authorization")
            .await?
            .map_err(|code| idp(format!("device authorization: {}", code_shown(&code))))?;
        // The caller shows or opens these: never a non-web URL.
        let links = std::iter::once(&d.verification_uri).chain(&d.verification_uri_complete);
        if !links.into_iter().all(|u| self.http.url_allowed(u)) {
            return Err(idp("device authorization: verification URI is not https"));
        }
        Ok(PendingLogin {
            user_code: d.user_code,
            verification_uri: d.verification_uri,
            verification_uri_complete: d.verification_uri_complete,
            device_code: Zeroizing::new(d.device_code),
            interval: initial_interval(d.interval),
            deadline: Instant::now() + wait_cap(d.expires_in),
            token_endpoint: ep.token,
            client_id: self.issuer.client_id.clone(),
            http: self.http.clone(),
        })
    }
}

/// A started device flow: show `user_code` and `verification_uri` (step 5), then [`Self::wait`].
pub struct PendingLogin {
    /// The code the person types.
    pub user_code: String,
    /// Where they type it.
    pub verification_uri: String,
    /// The same with the code filled in, to open in a browser.
    pub verification_uri_complete: Option<String>,
    device_code: Zeroizing<String>,
    interval: Duration,
    deadline: Instant,
    token_endpoint: String,
    client_id: String,
    http: IdpHttp,
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .finish_non_exhaustive()
    }
}

impl PendingLogin {
    /// Polls the token endpoint until the person approves, denies or the code expires (step 6).
    pub async fn wait(mut self) -> Result<DeviceTokens, ClientError> {
        loop {
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ClientError::Expired);
            }
            sleep(self.interval.min(left)).await;
            // The request, too, ends at the deadline (design/05 §2.3).
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ClientError::Expired);
            }
            let form = [
                ("grant_type", DEVICE_GRANT),
                ("device_code", self.device_code.as_str()),
                ("client_id", self.client_id.as_str()),
            ];
            let reply = self
                .http
                .post_form::<RawTokens>(&self.token_endpoint, &form, "token");
            match tokio::time::timeout(left, reply)
                .await
                .map_err(|_| ClientError::Expired)??
            {
                Ok(t) => return Ok(t.into()),
                Err(code) => poll_step(&mut self.interval, &code)?,
            }
        }
    }
}

/// The interval to start with: the IdP's, else 5 s; never below 1 s.
pub(crate) fn initial_interval(interval: Option<u64>) -> Duration {
    interval.map_or(DEFAULT_INTERVAL, |s| Duration::from_secs(s.max(1)))
}

/// How long to poll in total: `min(expires_in, 15 min)`.
pub(crate) fn wait_cap(expires_in: u64) -> Duration {
    Duration::from_secs(expires_in).min(MAX_WAIT)
}

/// One OAuth error answer while polling: keep polling (`authorization_pending`, `slow_down` with
/// 5 s more), or stop.
pub(crate) fn poll_step(interval: &mut Duration, code: &str) -> Result<(), ClientError> {
    match code {
        "authorization_pending" => Ok(()),
        "slow_down" => {
            *interval = interval.saturating_add(SLOW_DOWN);
            Ok(())
        }
        "access_denied" => Err(ClientError::AccessDenied),
        "expired_token" => Err(ClientError::Expired),
        other => Err(idp(format!("token: {}", code_shown(other)))),
    }
}

/// The token endpoint's JSON (RFC 6749 §5.1).
#[derive(Deserialize)]
pub(crate) struct RawTokens {
    id_token: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

impl From<RawTokens> for DeviceTokens {
    fn from(r: RawTokens) -> Self {
        Self {
            id_token: r.id_token.map(Zeroizing::new),
            access_token: r.access_token.map(Zeroizing::new),
            refresh_token: r.refresh_token.map(Zeroizing::new),
            expires_in: r.expires_in,
        }
    }
}

/// A token endpoint's answer. `Debug` never shows a token.
pub struct DeviceTokens {
    id_token: Option<Zeroizing<String>>,
    access_token: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
    expires_in: Option<u64>,
}

impl std::fmt::Debug for DeviceTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceTokens")
            .field("id_token", &self.id_token.is_some())
            .field("access_token", &self.access_token.is_some())
            .field("refresh_token", &self.refresh_token.is_some())
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl DeviceTokens {
    /// The bearer for `WhoAmI` (step 7).
    pub fn bearer(&self, kind: BearerKind) -> Option<&str> {
        match kind {
            BearerKind::IdToken => self.id_token.as_deref().map(String::as_str),
            BearerKind::AccessToken => self.access_token.as_deref().map(String::as_str),
        }
    }

    /// Whether the answer carries a refresh token.
    pub fn has_refresh_token(&self) -> bool {
        self.refresh_token.is_some()
    }

    /// The credential to save once `WhoAmI` returned `principal_id`. `expires_at` is the ID
    /// token's `exp` for the `id_token` bearer, else `now + expires_in`.
    pub fn into_credential(
        self,
        issuer: &LoginIssuer,
        principal_id: PrincipalId,
        now: TimestampMs,
    ) -> Result<Credential, ClientError> {
        let id_token = self.id_token.ok_or_else(|| idp("token: no id_token"))?;
        let expires_at = match issuer.bearer {
            BearerKind::IdToken => {
                let exp = id_claims(&id_token)
                    .ok_or_else(|| idp("token: id_token has no exp"))?
                    .exp;
                TimestampMs::from_millis(exp.saturating_mul(1000))
            }
            BearerKind::AccessToken => {
                if self.access_token.is_none() {
                    return Err(idp("token: no access_token"));
                }
                let secs = self.expires_in.ok_or_else(|| idp("token: no expires_in"))?;
                now.saturating_add(Duration::from_secs(secs))
            }
        };
        Ok(Credential::Oidc {
            issuer: issuer.issuer.clone(),
            issuer_name: issuer.name.clone(),
            bearer: issuer.bearer.as_str().to_owned(),
            id_token,
            access_token: self.access_token,
            refresh_token: self.refresh_token,
            expires_at,
            principal_id,
        })
    }

    pub(crate) fn id_token(&self) -> Option<&str> {
        self.bearer(BearerKind::IdToken)
    }

    /// The access and refresh tokens, moved out still wiped, and `expires_in`.
    pub(crate) fn parts(
        self,
    ) -> (
        Option<Zeroizing<String>>,
        Option<Zeroizing<String>>,
        Option<u64>,
    ) {
        (self.access_token, self.refresh_token, self.expires_in)
    }

    /// A wiped copy of the ID token, for a refresh.
    pub(crate) fn id_token_owned(&self) -> Option<Zeroizing<String>> {
        self.id_token.clone()
    }
}

/// The ID-token claims the client reads, without verifying the signature: the daemon verifies
/// the token; the client only times its refresh and finds its client id.
#[derive(Deserialize)]
pub(crate) struct IdClaims {
    pub(crate) exp: i64,
    #[serde(default)]
    pub(crate) azp: Option<String>,
    #[serde(default)]
    pub(crate) aud: Option<serde_json::Value>,
}

pub(crate) fn id_claims(id_token: &str) -> Option<IdClaims> {
    jsonwebtoken::dangerous::insecure_decode_claims(id_token).ok()
}
