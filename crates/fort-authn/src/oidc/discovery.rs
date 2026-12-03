//! Discovery and JWKS fetches for one issuer (design/05 §3.2): HTTPS with the system trust
//! store, `http_timeout`, no redirects, bodies capped at 64 KiB.

use std::path::Path;
use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use openidconnect::reqwest;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::config::{IssuerSettings, OidcConfigError};

/// Largest discovery document or JWKS accepted.
const MAX_BODY: usize = 64 * 1024;

/// Why one fetch failed. Never carries a response body.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// Connect, TLS, timeout or a non-200 status.
    #[error("IdP request failed")]
    Http,
    /// Over 64 KiB.
    #[error("IdP response too large")]
    TooLarge,
    /// Not the expected JSON, or a discovery document that fails its checks.
    #[error("IdP response invalid")]
    Invalid,
}

/// The discovery document's fields Fort reads.
#[derive(serde::Deserialize)]
struct Discovery {
    issuer: String,
    jwks_uri: String,
    #[serde(default)]
    device_authorization_endpoint: Option<String>,
    #[serde(default)]
    token_endpoint: Option<String>,
}

/// An issuer's device-flow endpoints, both checked by [`IdpClient::url_allowed`].
#[derive(Clone, Debug)]
pub(crate) struct Endpoints {
    /// `device_authorization_endpoint`.
    pub(crate) device: String,
    /// `token_endpoint`.
    pub(crate) token: String,
}

/// The HTTP client of one issuer.
#[derive(Debug)]
pub(crate) struct IdpClient {
    http: reqwest::Client,
    issuer: String,
    allow_insecure_http: bool,
}

/// The OS CA bundle on Ubuntu 24.04.
const OS_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The certificates of a PEM bundle; an unreadable, malformed or empty bundle is an error.
fn load_roots(path: &Path) -> Result<Vec<reqwest::Certificate>, String> {
    let pem = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match reqwest::Certificate::from_pem_bundle(&pem) {
        Ok(certs) if !certs.is_empty() => Ok(certs),
        Ok(_) => Err(format!("{}: no certificates", path.display())),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The OS trust store: `SSL_CERT_FILE` if set, else the OS bundle if it exists. Either must load
/// (fail closed: a broken bundle never widens trust to the built-in roots). `None`, the built-in
/// roots, only when neither is present.
fn system_roots() -> Result<Option<Vec<reqwest::Certificate>>, String> {
    if let Some(path) = std::env::var_os("SSL_CERT_FILE") {
        return load_roots(Path::new(&path)).map(Some);
    }
    let os = Path::new(OS_BUNDLE);
    // `try_exists`: a bundle we cannot even look at is an error, not an absent one.
    match os.try_exists() {
        Ok(true) => load_roots(os).map(Some),
        Ok(false) => Ok(None),
        Err(e) => Err(format!("{OS_BUNDLE}: {e}")),
    }
}

impl IdpClient {
    pub(crate) fn new(s: &IssuerSettings) -> Result<Self, OidcConfigError> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(s.http_timeout)
            .timeout(s.http_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .https_only(!s.allow_insecure_http);
        let roots =
            system_roots().map_err(|e| OidcConfigError::HttpClient(s.name.to_string(), e))?;
        tracing::info!(issuer = %s.name, system_roots = roots.is_some(), "IdP trust roots");
        if let Some(roots) = roots {
            b = roots
                .into_iter()
                .fold(b.tls_built_in_root_certs(false), |b, c| {
                    b.add_root_certificate(c)
                });
        }
        let http = b
            .build()
            .map_err(|e| OidcConfigError::HttpClient(s.name.to_string(), e.to_string()))?;
        Ok(Self {
            http,
            issuer: s.issuer.as_str().to_owned(),
            allow_insecure_http: s.allow_insecure_http,
        })
    }

    /// The discovery document, whose `issuer` must be exactly this issuer.
    async fn discovery(&self) -> Result<Discovery, FetchError> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let (doc, _): (Discovery, _) = self.get_json(&url).await?;
        if doc.issuer != self.issuer {
            return Err(FetchError::Invalid);
        }
        Ok(doc)
    }

    /// Discovery, then the JWKS: the key set and its `Cache-Control: max-age`, if any.
    pub(crate) async fn fetch_keys(&self) -> Result<(JwkSet, Option<Duration>), FetchError> {
        let doc = self.discovery().await?;
        if !self.url_allowed(&doc.jwks_uri) {
            return Err(FetchError::Invalid);
        }
        self.get_json(&doc.jwks_uri).await
    }

    /// The device-authorization and token endpoints from discovery; both must be present and
    /// allowed.
    pub(crate) async fn endpoints(&self) -> Result<Endpoints, FetchError> {
        let doc = self.discovery().await?;
        match (doc.device_authorization_endpoint, doc.token_endpoint) {
            (Some(device), Some(token))
                if self.url_allowed(&device) && self.url_allowed(&token) =>
            {
                Ok(Endpoints { device, token })
            }
            _ => Err(FetchError::Invalid),
        }
    }

    /// A form `POST`: the status and the JSON body (`Null` when the body is not JSON). Any
    /// status is returned, since OAuth errors come as 400s; only transport failures and bodies
    /// over 64 KiB are errors. The body is never logged.
    pub(crate) async fn post_form<F: serde::Serialize + ?Sized>(
        &self,
        url: &str,
        form: &F,
    ) -> Result<(u16, Value), FetchError> {
        let resp = self
            .http
            .post(url)
            .form(form)
            .send()
            .await
            .map_err(|_| FetchError::Http)?;
        let status = resp.status().as_u16();
        let body = read_capped(resp).await?;
        Ok((status, serde_json::from_slice(&body).unwrap_or(Value::Null)))
    }

    /// `https`, or loopback `http` when the issuer allows it.
    pub(crate) fn url_allowed(&self, url: &str) -> bool {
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

    async fn get_json<T: DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<(T, Option<Duration>), FetchError> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|_| FetchError::Http)?;
        if resp.status() != reqwest::StatusCode::OK {
            return Err(FetchError::Http);
        }
        let max_age = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .and_then(max_age);
        let body = read_capped(resp).await?;
        let v = serde_json::from_slice(&body).map_err(|_| FetchError::Invalid)?;
        Ok((v, max_age))
    }
}

/// The response body, at most 64 KiB.
async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| FetchError::Http)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(FetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `max-age=<seconds>` from a `Cache-Control` value.
fn max_age(v: &str) -> Option<Duration> {
    v.split(',').find_map(|d| {
        let (k, n) = d.trim().split_once('=')?;
        k.eq_ignore_ascii_case("max-age")
            .then(|| n.trim().parse().ok().map(Duration::from_secs))?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_006_unusable_ca_bundle_is_refused() {
        // contract: AUTH-006 (fail closed: never fall back to wider trust)
        let dir = std::env::temp_dir().join(format!("fort-authn-roots-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (empty, junk) = (dir.join("empty.pem"), dir.join("junk.pem"));
        std::fs::write(&empty, b"").unwrap();
        std::fs::write(
            &junk,
            b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        for bad in [dir.join("missing.pem"), empty, junk] {
            assert!(load_roots(&bad).is_err(), "{}", bad.display());
        }
    }

    #[test]
    fn max_age_parses() {
        assert_eq!(
            max_age("public, max-age=600"),
            Some(Duration::from_mins(10))
        );
        assert_eq!(max_age("Max-Age=5"), Some(Duration::from_secs(5)));
        assert_eq!(max_age("no-store"), None);
        assert_eq!(max_age("max-age=x"), None);
    }
}
