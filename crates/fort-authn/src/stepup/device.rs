//! The device-flow wire format (RFC 8628 §3.1–§3.5): the device request, its answer and the
//! token endpoint's replies. The device code stays in `Zeroizing` memory and is never logged.

use std::time::Duration;

use fort_config::approvals::StepUpOidc;
use fort_core::approval::StepUpChallenge;
use fort_core::stepup::{DeviceStart, StepUpError};
use serde_json::Value;
use zeroize::Zeroizing;

use super::oidc::StepUpIssuer;
use crate::oidc::discovery::{FetchError, IdpClient};

/// The device-code grant type.
pub(crate) const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// Longest device code accepted, in bytes.
const MAX_DEVICE_CODE: usize = 4096;
/// Longest user code accepted, in bytes.
const MAX_USER_CODE: usize = 64;
/// Longest `expires_in` and `interval` accepted, in seconds.
const MAX_SECS: u64 = 3600;
/// RFC 8628's default poll interval, in seconds.
const DEFAULT_INTERVAL: u64 = 5;

/// The device-authorization form: `client_id`, `scope=openid`, the challenge nonce when
/// `send_nonce` is set, then the issuer's merged parameters (`acr_values`, `extra_params`,
/// `step_up_params`), which `OidcDeviceFlow::new` checked for conflicts.
pub(crate) fn device_request(
    issuer: &StepUpIssuer,
    c: &StepUpChallenge,
    step_up: &StepUpOidc,
) -> Vec<(String, String)> {
    let mut form = vec![
        ("client_id".to_owned(), issuer.settings.client_id.clone()),
        ("scope".to_owned(), "openid".to_owned()),
    ];
    if step_up.send_nonce {
        form.push(("nonce".to_owned(), c.nonce.clone()));
    }
    form.extend(issuer.params.iter().map(|(k, v)| (k.clone(), v.clone())));
    form
}

/// The device-authorization answer: what the human is shown, and the device code. A missing,
/// oversized or disallowed field is `IdpUnavailable`. Google names the URI `verification_url`
/// (M0 L-K4). The interval is raised to at least `min_poll`.
pub(crate) fn parse_start(
    body: &Value,
    http: &IdpClient,
    min_poll: Duration,
) -> Result<(DeviceStart, Zeroizing<String>), StepUpError> {
    let bad = || StepUpError::IdpUnavailable;
    let text = |k: &str| body.get(k).and_then(Value::as_str);
    let device_code = text("device_code")
        .filter(|d| !d.is_empty() && d.len() <= MAX_DEVICE_CODE)
        .ok_or_else(bad)?;
    let user_code = text("user_code")
        .filter(|u| {
            (1..=MAX_USER_CODE).contains(&u.len())
                && u.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        })
        .ok_or_else(bad)?;
    let verification_uri = text("verification_uri")
        .or_else(|| text("verification_url"))
        .filter(|u| http.url_allowed(u))
        .ok_or_else(bad)?;
    let verification_uri_complete = match body.get("verification_uri_complete") {
        None | Some(Value::Null) => None,
        Some(Value::String(u)) if http.url_allowed(u) => Some(u.clone()),
        Some(_) => return Err(bad()),
    };
    let secs = |v: &Value| v.as_u64().filter(|s| (1..=MAX_SECS).contains(s));
    let expires_in = body.get("expires_in").and_then(secs).ok_or_else(bad)?;
    let interval = match body.get("interval") {
        None | Some(Value::Null) => DEFAULT_INTERVAL,
        Some(v) => secs(v).ok_or_else(bad)?,
    };
    let start = DeviceStart {
        user_code: user_code.to_owned(),
        verification_uri: verification_uri.to_owned(),
        verification_uri_complete,
        expires_in: Duration::from_secs(expires_in),
        interval: Duration::from_secs(interval).max(min_poll),
    };
    Ok((start, Zeroizing::new(device_code.to_owned())))
}

/// One token-endpoint reply.
pub(crate) enum Poll {
    /// The ID token; the other tokens in the reply are dropped unread.
    Tokens(Zeroizing<String>),
    /// `authorization_pending`.
    Pending,
    /// `slow_down`.
    SlowDown,
    /// `access_denied`.
    Denied,
    /// `expired_token` or `invalid_grant`.
    Expired,
    /// A transport failure or a 5xx: retried until the deadline.
    Retry,
    /// Any other answer.
    Fail,
}

/// Classifies one token-endpoint reply.
pub(crate) fn poll_result(reply: Result<(u16, Value), FetchError>) -> Poll {
    let Ok((status, body)) = reply else {
        return Poll::Retry;
    };
    if status == 200 {
        return match body.get("id_token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Poll::Tokens(Zeroizing::new(t.to_owned())),
            _ => Poll::Fail,
        };
    }
    if status >= 500 {
        return Poll::Retry;
    }
    match body.get("error").and_then(Value::as_str) {
        Some("authorization_pending") => Poll::Pending,
        Some("slow_down") => Poll::SlowDown,
        Some("access_denied") => Poll::Denied,
        Some("expired_token" | "invalid_grant") => Poll::Expired,
        _ => Poll::Fail,
    }
}
