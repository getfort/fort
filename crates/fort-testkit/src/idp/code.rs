//! The fake IdP's authorization endpoint and authorization-code grant with PKCE (RFC 6749 §4.1,
//! RFC 7636), for the operator console's sign-in tests (design/17 §3.1, M22a). Codes and their
//! refresh tokens live here, apart from the device flow's; the IdP clock is the device flow's.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, Header};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::watch;

use super::{IdpState, Shared, lock, offline};

/// The longest a code is accepted after `/authorize` issued it, IdP time.
const CODE_TTL_S: u64 = 60;

/// The `nonce` of ID tokens the code grant issues.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CodeNonce {
    /// The `nonce` parameter `/authorize` was given, if any.
    #[default]
    Echo,
    /// No `nonce` claim.
    Omit,
    /// This value, whatever `/authorize` was given.
    Fixed(String),
}

/// A code `/authorize` issued and the token endpoint has not yet consumed.
struct Pending {
    client_id: String,
    redirect_uri: String,
    challenge: String,
    nonce: Option<String>,
    sub: String,
    /// IdP time, seconds: also the ID token's `auth_time`.
    created: u64,
}

/// What a code-grant refresh token stands for.
#[derive(Clone)]
struct CodeGrant {
    sub: String,
    client_id: String,
    auth_time: u64,
}

/// Codes, their refresh tokens and the test switches.
pub(crate) struct Codes {
    pub(super) clients: Vec<String>,
    pub(super) login_subject: Option<String>,
    pending: HashMap<String, Pending>,
    refresh: HashMap<String, CodeGrant>,
    pub(super) secrets: HashMap<String, String>,
    pub(super) access_aud: Option<Value>,
    pub(super) id_token_aud: Option<Value>,
    pub(super) nonce: CodeNonce,
    pub(super) ttl: u64,
    pub(super) fail_next_refresh: bool,
    pub(super) refresh_omit_id_token: bool,
    pub(super) last_authorize: Option<BTreeMap<String, String>>,
    pub(super) last_token: Option<BTreeMap<String, String>>,
    pub(super) hold: Option<Arc<HoldInner>>,
}

impl Default for Codes {
    fn default() -> Self {
        Self {
            clients: vec!["fort".into()],
            login_subject: None,
            pending: HashMap::new(),
            refresh: HashMap::new(),
            secrets: HashMap::new(),
            access_aud: None,
            id_token_aud: None,
            nonce: CodeNonce::Echo,
            ttl: 3600,
            fail_next_refresh: false,
            refresh_omit_id_token: false,
            last_authorize: None,
            last_token: None,
            hold: None,
        }
    }
}

/// The shared side of a [`TokenHold`].
pub(crate) struct HoldInner {
    seen: watch::Sender<bool>,
    released: watch::Sender<bool>,
}

/// Holds `POST /token` requests until released (or dropped). From
/// [`super::FakeIdp::hold_token_requests`].
pub struct TokenHold {
    inner: Arc<HoldInner>,
}

impl TokenHold {
    pub(super) fn new() -> (Self, Arc<HoldInner>) {
        let inner = Arc::new(HoldInner {
            seen: watch::Sender::new(false),
            released: watch::Sender::new(false),
        });
        (
            Self {
                inner: inner.clone(),
            },
            inner,
        )
    }

    /// A token request has arrived and is waiting.
    pub fn seen(&self) -> bool {
        *self.inner.seen.borrow()
    }

    /// Returns once a token request has arrived.
    pub async fn wait_seen(&self) {
        let mut rx = self.inner.seen.subscribe();
        // The sender lives in `self`, so this ends only when a request is seen.
        let _ = rx.wait_for(|seen| *seen).await;
    }

    /// Lets waiting and later token requests through.
    pub fn release(&self) {
        self.inner.released.send_replace(true);
    }
}

impl Drop for TokenHold {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) fn routes() -> Router<Shared> {
    Router::new().route("/authorize", get(authorize))
}

/// RFC 3986 unreserved characters stay; every other byte is `%XX`.
fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn bad_request() -> Response {
    StatusCode::BAD_REQUEST.into_response()
}

fn invalid_grant() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "invalid_grant" })),
    )
        .into_response()
}

/// A 43-character base64url PKCE challenge (SHA-256, RFC 7636 §4.2).
fn challenge_ok(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `GET /authorize`: checks the request, then redirects with a code for the login subject, or
/// with `error=access_denied` when there is none.
async fn authorize(
    State(state): State<Shared>,
    Query(p): Query<BTreeMap<String, String>>,
) -> Response {
    let mut s = lock(&state);
    if s.offline {
        return offline();
    }
    s.code.last_authorize = Some(p.clone());
    let get = |k: &str| p.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let (Some("code"), Some(client), Some(redirect), Some("S256"), Some(challenge), Some(st)) = (
        get("response_type"),
        get("client_id"),
        get("redirect_uri"),
        get("code_challenge_method"),
        get("code_challenge"),
        get("state"),
    ) else {
        return bad_request();
    };
    if !s.code.clients.iter().any(|c| c == client) || !challenge_ok(challenge) {
        return bad_request();
    }
    let query = match s.code.login_subject.clone() {
        Some(sub) => {
            let code = format!("fake-code-{}", ulid::Ulid::generate());
            let created = s.device.now_s();
            let pending = Pending {
                client_id: client.to_owned(),
                redirect_uri: redirect.to_owned(),
                challenge: challenge.to_owned(),
                nonce: p.get("nonce").cloned(),
                sub,
                created,
            };
            s.code.pending.insert(code.clone(), pending);
            format!("code={}&state={}", encode(&code), encode(st))
        }
        None => format!("error=access_denied&state={}", encode(st)),
    };
    let sep = if redirect.contains('?') { '&' } else { '?' };
    let Ok(location) = HeaderValue::from_str(&format!("{redirect}{sep}{query}")) else {
        return bad_request();
    };
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

/// The first step of every `POST /token`: waits while held, records the request, answers 503
/// offline, and handles the code grant and its refresh tokens. `None` hands the request to the
/// device flow's grants.
pub(super) async fn token(state: &Shared, p: &BTreeMap<String, String>) -> Option<Response> {
    let hold = lock(state).code.hold.clone();
    if let Some(h) = hold {
        h.seen.send_replace(true);
        let mut rx = h.released.subscribe();
        // `h` keeps the sender alive, so this ends only on release.
        let _ = rx.wait_for(|released| *released).await;
    }
    let mut s = lock(state);
    s.code.last_token = Some(p.clone());
    if s.offline {
        return Some(offline());
    }
    let get = |k: &str| p.get(k).map(String::as_str);
    match get("grant_type") {
        Some("authorization_code") => Some(code_grant(&mut s, p)),
        Some("refresh_token") => {
            let grant = s.code.refresh.get(get("refresh_token")?).cloned()?;
            Some(refresh_grant(&mut s, p, &grant))
        }
        _ => None,
    }
}

/// The client secret, when one is required for `client`, matches.
fn secret_ok(s: &IdpState, client: &str, p: &BTreeMap<String, String>) -> bool {
    s.code
        .secrets
        .get(client)
        .is_none_or(|want| p.get("client_secret") == Some(want))
}

fn code_grant(s: &mut IdpState, p: &BTreeMap<String, String>) -> Response {
    let get = |k: &str| p.get(k).map(String::as_str);
    let Some(pending) = s.code.pending.remove(get("code").unwrap_or_default()) else {
        return invalid_grant();
    };
    let verifier = get("code_verifier").unwrap_or_default();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if s.device.now_s() > pending.created.saturating_add(CODE_TTL_S)
        || get("client_id") != Some(pending.client_id.as_str())
        || get("redirect_uri") != Some(pending.redirect_uri.as_str())
        || challenge != pending.challenge
        || !secret_ok(s, &pending.client_id, p)
    {
        return invalid_grant();
    }
    let nonce = match &s.code.nonce {
        CodeNonce::Echo => pending.nonce.clone(),
        CodeNonce::Omit => None,
        CodeNonce::Fixed(n) => Some(n.clone()),
    };
    let grant = CodeGrant {
        sub: pending.sub,
        client_id: pending.client_id,
        auth_time: pending.created,
    };
    let refresh = format!("fake-code-refresh-{}", ulid::Ulid::generate());
    s.code.refresh.insert(refresh.clone(), grant.clone());
    reply(s, &grant, true, nonce, &refresh)
}

fn refresh_grant(s: &mut IdpState, p: &BTreeMap<String, String>, grant: &CodeGrant) -> Response {
    let client_ok = p.get("client_id").is_none_or(|c| *c == grant.client_id);
    if std::mem::take(&mut s.code.fail_next_refresh)
        || !client_ok
        || !secret_ok(s, &grant.client_id, p)
    {
        return invalid_grant();
    }
    let with_id = !s.code.refresh_omit_id_token;
    let refresh = p.get("refresh_token").cloned().unwrap_or_default();
    reply(s, grant, with_id, None, &refresh)
}

/// The token reply: an ID token (with `nonce`, if any) when `with_id`, a JWT access token and
/// `refresh`.
fn reply(
    s: &IdpState,
    grant: &CodeGrant,
    with_id: bool,
    nonce: Option<String>,
    refresh: &str,
) -> Response {
    let now = s.device.now_s();
    let ttl = s.code.ttl;
    let client = Value::String(grant.client_id.clone());
    let claims = |aud: &Option<Value>| {
        json!({
            "iss": s.issuer, "aud": aud.clone().unwrap_or_else(|| client.clone()),
            "sub": grant.sub, "iat": now, "exp": now.saturating_add(ttl),
            "email": format!("{}@example.com", grant.sub), "groups": ["sre"],
        })
    };
    let mut body = Map::new();
    let Some(access) = sign(s, &claims(&s.code.access_aud)) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    body.insert("access_token".into(), access.into());
    if with_id {
        let mut id = claims(&s.code.id_token_aud);
        if let Some(o) = id.as_object_mut() {
            o.insert("azp".into(), client.clone());
            o.insert("auth_time".into(), grant.auth_time.into());
            if let Some(n) = nonce {
                o.insert("nonce".into(), n.into());
            }
        }
        let Some(id) = sign(s, &id) else {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        };
        body.insert("id_token".into(), id.into());
    }
    body.insert("refresh_token".into(), refresh.into());
    body.insert("token_type".into(), "Bearer".into());
    body.insert("expires_in".into(), ttl.into());
    Json(Value::Object(body)).into_response()
}

/// RS256 with the current key; `Header::new` sets `typ` `JWT`.
fn sign(s: &IdpState, claims: &Value) -> Option<String> {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(s.current.kid.clone());
    jsonwebtoken::encode(&h, claims, &s.current.enc).ok()
}

#[cfg(test)]
#[path = "code_tests.rs"]
mod tests;
