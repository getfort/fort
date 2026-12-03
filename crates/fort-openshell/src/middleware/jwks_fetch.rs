//! One HTTPS GET of the gateway's JWKS (design/02 §2.4): `hyper` over `tokio-rustls`, the gateway
//! CA as the only trust root, HTTP/1.1, no redirect followed, status 200 only, a body of at most
//! 64 KiB, and one deadline over connect, handshake, request, headers and body together. A failure
//! carries only its class, never a body, header or TLS detail.

use std::future::Future;
use std::io;
use std::pin::Pin;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::header::{ACCEPT, CONNECTION, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::jwks::JwksCheck;
use super::keys::Listed;

/// The largest JWKS accepted.
const MAX_BODY: usize = 64 * 1024;

/// A byte stream to the gateway.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// A connection being opened.
pub type Dialing<'a> = Pin<Box<dyn Future<Output = io::Result<Box<dyn Duplex>>> + Send + 'a>>;

/// Opens the byte stream a check speaks TLS over: TCP in production.
pub trait Dial: Send + Sync {
    /// Connects.
    fn dial(&self) -> Dialing<'_>;
}

/// TCP to the JWKS URL's host and port.
pub(super) struct TcpDial {
    pub(super) host: String,
    pub(super) port: u16,
}

impl Dial for TcpDial {
    fn dial(&self) -> Dialing<'_> {
        Box::pin(async move {
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            Ok(Box::new(tcp) as Box<dyn Duplex>)
        })
    }
}

/// The host and port to dial for `url`: an `https` URL with a host, port 443 by default, and an IPv6
/// literal without its brackets (`Uri::host` keeps them, the socket address does not parse them).
pub(super) fn dial_target(url: &hyper::Uri) -> Option<(String, u16)> {
    let host = url.host().filter(|_| url.scheme_str() == Some("https"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((host.to_owned(), url.port_u16().unwrap_or(443)))
}

/// Why a check could not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Timeout,
    Connect,
    Tls,
    Http,
    Status,
    TooLarge,
    Format,
}

impl Failure {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Status => "status",
            Self::TooLarge => "too_large",
            Self::Format => "format",
        }
    }
}

/// The keys the gateway lists, or why they could not be read; the whole attempt has
/// `check.timeout`.
pub(super) async fn get_jwks(check: &JwksCheck) -> Result<Vec<Listed>, Failure> {
    tokio::time::timeout(check.timeout, fetch(check))
        .await
        .map_err(|_| Failure::Timeout)?
}

async fn fetch(check: &JwksCheck) -> Result<Vec<Listed>, Failure> {
    let tcp = check.dial.dial().await.map_err(|_| Failure::Connect)?;
    let tls = TlsConnector::from(check.tls.clone())
        .connect(check.server_name.clone(), tcp)
        .await
        .map_err(|_| Failure::Tls)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|_| Failure::Http)?;
    let host = check.url.authority().map_or("", |a| a.as_str()).to_owned();
    let request = Request::builder()
        .method(Method::GET)
        .uri(check.url.path())
        .header(HOST, host)
        .header(ACCEPT, "application/json")
        .header(CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| Failure::Http)?;
    let exchange = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Http)?;
        if response.status() != StatusCode::OK {
            return Err(Failure::Status);
        }
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|_| Failure::TooLarge)?
            .to_bytes();
        parse_jwks(&body)
    };
    // The connection is driven beside the exchange and dropped with it: a stalled gateway leaves
    // no task behind once the deadline drops this future. However the connection ends (hyper
    // shuts it down after a `Connection: close` answer, which can fail with a broken pipe once the
    // gateway has hung up), the exchange alone says whether the answer arrived: it resolves with
    // the response or an error once the connection is gone.
    tokio::pin!(exchange, conn);
    tokio::select! {
        result = &mut exchange => result,
        _ = &mut conn => exchange.await,
    }
}

/// The `{kid, x}` of each key of a JWKS document: `None` for an entry without a string `kid` or
/// an `x` that is not 32 bytes of base64url. Anything that is not an object with a `keys` array
/// is [`Failure::Format`].
pub(super) fn parse_jwks(body: &[u8]) -> Result<Vec<Listed>, Failure> {
    let doc: Value = serde_json::from_slice(body).map_err(|_| Failure::Format)?;
    let keys = doc
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(Failure::Format)?;
    Ok(keys.iter().map(listed).collect())
}

fn listed(entry: &Value) -> Listed {
    let kid = entry.get("kid")?.as_str()?.to_owned();
    let x = URL_SAFE_NO_PAD.decode(entry.get("x")?.as_str()?).ok()?;
    Some((kid, <[u8; 32]>::try_from(x).ok()?))
}
