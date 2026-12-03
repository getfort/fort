//! The fake IdP's device-authorisation and token endpoints (RFC 8628; design/05 §2.3, §3.4), for
//! the step-up (M07c) and CLI login (M07f) tests. The IdP keeps its own clock (the real time plus
//! what [`super::FakeIdp::advance`] added), independent of Fort's, as a real IdP's is.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use jsonwebtoken::{Algorithm, Header};
use serde_json::{Value, json};

use super::{IdpState, Shared, lock, offline};

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Device flows, refresh tokens and the test switches.
#[derive(Debug)]
pub(crate) struct Flows {
    pending: HashMap<String, Flow>,
    refresh: HashMap<String, Grant>,
    pub(super) omit_nonce: bool,
    pub(super) omit_auth_time: bool,
    pub(super) fault: Option<TokenFault>,
    pub(super) expires_in: u64,
    pub(super) last_request: Option<BTreeMap<String, String>>,
    /// How far the IdP's clock is ahead of the real one.
    pub(super) ahead: Duration,
}

impl Default for Flows {
    fn default() -> Self {
        Self {
            pending: HashMap::new(),
            refresh: HashMap::new(),
            omit_nonce: false,
            omit_auth_time: false,
            fault: None,
            expires_in: 600,
            last_request: None,
            ahead: Duration::ZERO,
        }
    }
}

/// A bad ID token the device flow issues instead of a good one (design/03 §7.2 S5, S8, S9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenFault {
    /// `nonce` is not the one the flow was started with.
    WrongNonce,
    /// `aud` is another client.
    WrongAudience,
    /// `alg: none` and no signature.
    AlgNone,
    /// Signed with a key the JWKS never publishes.
    BadSignature,
}

#[derive(Debug)]
struct Flow {
    user_code: String,
    client_id: String,
    nonce: Option<String>,
    /// IdP time, seconds.
    expires_at: u64,
    status: Status,
}

#[derive(Debug)]
enum Status {
    Pending,
    /// By whom, and when (IdP time, seconds): the ID token's `auth_time`.
    Approved(String, u64),
    Denied,
}

/// What a refresh token stands for.
#[derive(Debug, Clone)]
struct Grant {
    sub: String,
    client_id: String,
    auth_time: u64,
}

impl Flows {
    /// Marks the flow with this user code as approved by `sub`; false if there is none.
    pub(super) fn decide(&mut self, user_code: &str, outcome: Option<&str>) -> bool {
        let now = self.now_s();
        self.pending
            .values_mut()
            .find(|f| f.user_code == user_code)
            .map(|f| {
                f.status =
                    outcome.map_or(Status::Denied, |sub| Status::Approved(sub.to_owned(), now));
            })
            .is_some()
    }
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/device", post(device))
        .route("/token", post(token))
}

impl Flows {
    /// The IdP's clock, seconds since the epoch.
    pub(super) fn now_s(&self) -> u64 {
        (SystemTime::now() + self.ahead)
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

fn oauth_error(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": code }))).into_response()
}

/// `POST /device`: starts a flow; every parameter is kept for `last_device_request`.
async fn device(State(state): State<Shared>, Form(p): Form<BTreeMap<String, String>>) -> Response {
    let mut s = lock(&state);
    if s.offline {
        return offline();
    }
    let id = ulid::Ulid::generate().to_string();
    let part = |r: std::ops::Range<usize>| id.get(r).unwrap_or_default().to_owned();
    let user_code = format!("{}-{}", part(18..22), part(22..26));
    let device_code = format!("fake-device-{id}");
    let expires_in = s.device.expires_in;
    let expires_at = s.device.now_s() + expires_in;
    s.device.pending.insert(
        device_code.clone(),
        Flow {
            user_code: user_code.clone(),
            client_id: p.get("client_id").cloned().unwrap_or_default(),
            nonce: p.get("nonce").cloned(),
            expires_at,
            status: Status::Pending,
        },
    );
    s.device.last_request = Some(p);
    let verify = format!("{}/activate", s.issuer);
    Json(json!({
        "device_code": device_code, "user_code": user_code,
        "verification_uri": verify,
        "verification_uri_complete": format!("{verify}?user_code={user_code}"),
        "expires_in": expires_in, "interval": 1,
    }))
    .into_response()
}

/// `POST /token`: the device-code and refresh-token grants (the code grant and its refresh
/// tokens are `code.rs`'s).
async fn token(State(state): State<Shared>, Form(p): Form<BTreeMap<String, String>>) -> Response {
    if let Some(done) = super::code::token(&state, &p).await {
        return done;
    }
    let mut s = lock(&state);
    if s.offline {
        return offline();
    }
    let get = |k: &str| p.get(k).map(String::as_str);
    let found = match get("grant_type") {
        Some(DEVICE_GRANT) => device_grant(
            &mut s.device,
            get("device_code").unwrap_or_default(),
            get("client_id"),
        ),
        Some("refresh_token") => s
            .device
            .refresh
            .get(get("refresh_token").unwrap_or_default())
            .map(|g| (g.clone(), None))
            .ok_or("invalid_grant"),
        _ => Err("unsupported_grant_type"),
    };
    let (grant, nonce) = match found {
        Ok(g) => g,
        Err(code) => return oauth_error(code),
    };
    let Some(id_token) = id_token(&s, &grant, nonce) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let refresh = get("refresh_token").map_or_else(
        || format!("fake-refresh-{}", ulid::Ulid::generate()),
        str::to_owned,
    );
    s.device.refresh.insert(refresh.clone(), grant);
    Json(json!({
        "id_token": id_token, "access_token": format!("fake-access-{}", ulid::Ulid::generate()),
        "refresh_token": refresh, "token_type": "Bearer", "expires_in": 3600,
    }))
    .into_response()
}

/// The device-code grant: the approved flow's grant and its `nonce`, or the RFC 8628 error. An
/// approved or expired code is consumed.
fn device_grant(
    d: &mut Flows,
    code: &str,
    client_id: Option<&str>,
) -> Result<(Grant, Option<String>), &'static str> {
    let flow = d.pending.get(code).ok_or("invalid_grant")?;
    if d.now_s() > flow.expires_at {
        d.pending.remove(code);
        return Err("expired_token");
    }
    if client_id != Some(flow.client_id.as_str()) {
        return Err("invalid_grant");
    }
    let (sub, auth_time) = match &flow.status {
        Status::Pending => return Err("authorization_pending"),
        Status::Denied => return Err("access_denied"),
        Status::Approved(sub, at) => (sub.clone(), *at),
    };
    let flow = d.pending.remove(code).ok_or("invalid_grant")?;
    let grant = Grant {
        sub,
        client_id: flow.client_id,
        auth_time,
    };
    Ok((grant, flow.nonce))
}

/// An ID token for `grant`, signed RS256 with the current key, honouring the omit switches and
/// the token fault.
fn id_token(s: &IdpState, grant: &Grant, nonce: Option<String>) -> Option<String> {
    let now = s.device.now_s();
    let fault = s.device.fault;
    let aud = match fault {
        Some(TokenFault::WrongAudience) => "other-client",
        _ => grant.client_id.as_str(),
    };
    let mut claims = json!({
        "iss": s.issuer, "aud": aud, "sub": grant.sub, "iat": now, "exp": now + 3600,
        "email": format!("{}@example.com", grant.sub), "groups": ["sre"],
    });
    let o = claims.as_object_mut()?;
    if !s.device.omit_auth_time {
        o.insert("auth_time".into(), grant.auth_time.into());
    }
    let nonce = match fault {
        Some(TokenFault::WrongNonce) => Some("not-the-challenge-nonce".to_owned()),
        _ => nonce,
    };
    if let (false, Some(n)) = (s.device.omit_nonce, nonce) {
        o.insert("nonce".into(), Value::String(n));
    }
    let key = match fault {
        Some(TokenFault::AlgNone) => {
            let header = json!({ "alg": "none", "typ": "JWT" });
            return Some(super::FakeIdp::mint_unsigned(&header, &claims));
        }
        Some(TokenFault::BadSignature) => &s.unpublished,
        _ => &s.current,
    };
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(key.kid.clone());
    jsonwebtoken::encode(&h, &claims, &key.enc).ok()
}

#[cfg(test)]
#[path = "device_tests.rs"]
mod tests;
