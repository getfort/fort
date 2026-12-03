//! A tiny browser: requests into the console service, cookies, gRPC-web frames.

use std::net::SocketAddr;

use http_body_util::BodyExt as _;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderMap, Method, Request, StatusCode, header};
use tonic::transport::server::TcpConnectInfo;
use tower::ServiceExt as _;

use crate::ConsoleService;

/// The browser's address.
pub(crate) const PEER: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 50_123);

/// One answer, fully read.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
    pub(crate) trailers: Option<HeaderMap>,
}

impl Answer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Every `Set-Cookie` value.
    pub(crate) fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    /// The value cookie `name` is set to (an empty value clears it).
    pub(crate) fn cookie(&self, name: &str) -> Option<String> {
        self.set_cookies().iter().find_map(|c| {
            let first = c.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            (k == name).then(|| v.to_owned())
        })
    }

    pub(crate) fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_owned()
    }

    /// The JSON `error` code of a refusal.
    pub(crate) fn error(&self) -> String {
        let v: serde_json::Value = serde_json::from_slice(&self.body).unwrap_or_default();
        v["error"].as_str().unwrap_or_default().to_owned()
    }

    /// The gRPC status: from the headers (trailers-only) or the gRPC-web trailer frame.
    pub(crate) fn grpc_status(&self) -> Option<(String, String)> {
        let pick = |h: &HeaderMap| {
            let s = h.get("grpc-status")?.to_str().ok()?.to_owned();
            let m = h
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            Some((s, m))
        };
        pick(&self.headers)
            .or_else(|| self.trailers.as_ref().and_then(pick))
            .or_else(|| web_trailers(&self.body).as_ref().and_then(pick))
    }
}

/// The trailer frame (flag 0x80) of a gRPC-web body, parsed.
pub(crate) fn web_trailers(body: &[u8]) -> Option<HeaderMap> {
    let mut rest = body;
    while rest.len() >= 5 {
        let flag = rest[0];
        let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
        let frame = rest.get(5..5 + len)?;
        if flag & 0x80 != 0 {
            let mut h = HeaderMap::new();
            for line in String::from_utf8_lossy(frame).split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    let k = http::HeaderName::from_bytes(k.trim().as_bytes()).ok()?;
                    h.insert(k, v.trim().parse().ok()?);
                }
            }
            return Some(h);
        }
        rest = &rest[5 + len..];
    }
    None
}

/// A gRPC-web frame holding `msg`.
pub(crate) fn frame(msg: &impl prost::Message) -> Vec<u8> {
    let bytes = msg.encode_to_vec();
    let mut out = vec![0u8];
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&bytes);
    out
}

/// A request builder with the console's peer already attached.
pub(crate) fn request(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b
        .body(Body::new(http_body_util::Full::new(
            prost::bytes::Bytes::from(body),
        )))
        .unwrap();
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(PEER),
    });
    req
}

/// Sends `req` and reads the whole answer.
pub(crate) fn send(
    svc: &ConsoleService,
    req: Request<Body>,
) -> impl std::future::Future<Output = Answer> + Send + use<> {
    let svc = svc.clone();
    async move { read(svc.oneshot(req).await.unwrap()).await }
}

/// Reads a response to the end.
pub(crate) async fn read(resp: http::Response<Body>) -> Answer {
    let (parts, body) = resp.into_parts();
    let collected = body.collect().await.unwrap();
    let trailers = collected.trailers().cloned();
    Answer {
        status: parts.status,
        headers: parts.headers,
        body: collected.to_bytes().to_vec(),
        trailers,
    }
}
