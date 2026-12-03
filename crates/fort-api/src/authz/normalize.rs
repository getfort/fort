//! Framework statuses get Fort's error shape (API-005, API-009). A non-OK `grpc-status` without
//! `grpc-status-details-bin` was produced by tonic itself (a codec error, a later client-stream
//! message over the size limit, a body error): its code, message and details are replaced with
//! the [`ApiError::from_framework`] mapping, and the original message, which may hold raw text,
//! is dropped (SEC-002). A status that already carries details passes unchanged.

use tonic::Code;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderMap};

use super::body::Observed;
use crate::error::ApiError;

const STATUS: &str = "grpc-status";
const MESSAGE: &str = "grpc-message";
const DETAILS: &str = "grpc-status-details-bin";

/// Rewrites a bare framework status in `map`; returns the final code when `map` has one.
pub fn rewrite(map: &mut HeaderMap) -> Option<Code> {
    let raw = map.get(STATUS)?.to_str().ok()?.parse::<i32>().ok()?;
    let code = Code::from_i32(raw);
    if code == Code::Ok || map.contains_key(DETAILS) {
        return Some(code);
    }
    let err = ApiError::from_framework(code);
    map.remove(STATUS);
    map.remove(MESSAGE);
    if tonic::Status::from(err.clone()).add_header(map).is_err() {
        // Cannot happen for our fixed messages; never leave the bare status behind.
        map.insert(STATUS, http::HeaderValue::from(Code::Internal as i32));
        return Some(Code::Internal);
    }
    Some(err.code())
}

/// Normalises `resp` (trailers-only headers now, trailers when they arrive) and reports the
/// final code to `on_code` once it is known.
pub fn normalize<B>(
    resp: http::Response<B>,
    on_code: impl FnOnce(Code) + Send + 'static,
) -> http::Response<Body>
where
    B: hyper::body::Body<Data = hyper::body::Bytes> + Send + Unpin + 'static,
    B::Error: Into<super::body::BoxError>,
{
    let (mut parts, body) = resp.into_parts();
    if let Some(code) = rewrite(&mut parts.headers) {
        on_code(code);
        return http::Response::from_parts(parts, Body::new(body));
    }
    let observed = Observed::new(body, move |trailers: &mut HeaderMap| {
        on_code(rewrite(trailers).unwrap_or(Code::Unknown));
    });
    http::Response::from_parts(parts, Body::new(observed))
}

/// The response of a refusal: trailers-only, with the `ErrorDetail`.
pub fn refusal(err: &ApiError) -> http::Response<Body> {
    tonic::Status::from(err.clone()).into_http()
}

#[cfg(test)]
#[path = "normalize_tests.rs"]
mod tests;
