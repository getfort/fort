//! A small raw HTTP/1.1 client for the console (SPA-464): the sign-in as a browser makes it
//! against the fake IdP, and an open gRPC-web stream whose end the test reads. No new
//! dependency: `TcpStream` and a few lines of parsing.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::time::Duration;

use fort_testkit::idp::FakeIdp;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// A desktop Chrome user agent, which the console's login page expects.
const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

/// One response: status, headers (lower-cased names) and the body, chunked framing removed.
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|h| h.0 == name)
            .map(|h| h.1.as_str())
    }

    /// The `name=value` pairs of every `Set-Cookie`, ready for a `Cookie` header.
    fn cookies(&self) -> Vec<String> {
        let all = self.headers.iter().filter(|h| h.0 == "set-cookie");
        all.filter_map(|h| h.1.split(';').next().map(str::to_owned))
            .collect()
    }
}

/// Splits `http://host:port/path?query` into the address and the request target.
fn split(url: &str) -> (SocketAddr, String) {
    let rest = url.strip_prefix("http://").expect("an http URL");
    let (host, target) = rest
        .split_once('/')
        .map_or((rest, String::new()), |(h, t)| (h, t.to_owned()));
    (
        host.parse().expect("a loopback address"),
        format!("/{target}"),
    )
}

/// A response head: the status, the headers and where the body starts.
type Head = (u16, Vec<(String, String)>, usize);

fn request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut head =
        format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: {CHROME}\r\n");
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(
        head,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

/// The start of `raw` up to the blank line, parsed, and the offset where the body begins.
fn parse_head(raw: &[u8]) -> Option<Head> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = String::from_utf8_lossy(&raw[..end]).into_owned();
    let mut lines = text.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Some((status, headers, end))
}

/// Removes HTTP chunked framing from `body` (as much of it as is whole).
fn unchunk(body: &[u8]) -> Vec<u8> {
    let (mut out, mut at) = (Vec::new(), 0);
    while let Some(line_end) = body[at..].windows(2).position(|w| w == b"\r\n") {
        let size =
            usize::from_str_radix(String::from_utf8_lossy(&body[at..at + line_end]).trim(), 16)
                .unwrap_or(0);
        let start = at + line_end + 2;
        if size == 0 || body.len() < start + size {
            break;
        }
        out.extend_from_slice(&body[start..start + size]);
        at = start + size + 2;
    }
    out
}

/// One request, answered in full (the server closes the connection).
pub(crate) async fn send(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, String)],
    body: &[u8],
) -> Reply {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&request(addr, method, target, headers, body))
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    reply_of(&raw)
}

fn reply_of(raw: &[u8]) -> Reply {
    let (status, headers, at) = parse_head(raw).expect("a response head");
    let chunked = headers
        .iter()
        .any(|h| h.0 == "transfer-encoding" && h.1.contains("chunked"));
    let body = if chunked {
        unchunk(&raw[at..])
    } else {
        raw[at..].to_vec()
    };
    Reply {
        status,
        headers,
        body,
    }
}

/// The browser's sign-in against `idp` as `sub`: the session cookie pair and the CSRF token.
pub(crate) async fn sign_in(idp: &FakeIdp, console: SocketAddr, sub: &str) -> (String, String) {
    idp.set_login_subject(Some(sub));
    let login = send(console, "GET", "/auth/login?return=/approvals", &[], &[]).await;
    assert_eq!(login.status, 302, "login redirects to the IdP");
    let state: Vec<String> = login.cookies();
    let (idp_addr, idp_target) = split(login.header("location").expect("an IdP location"));
    let at_idp = send(idp_addr, "GET", &idp_target, &[], &[]).await;
    assert_eq!(at_idp.status, 302, "the IdP redirects back with a code");
    let (_, callback) = split(at_idp.header("location").expect("a callback location"));
    let done = send(
        console,
        "GET",
        &callback,
        &[("Cookie", state.join("; "))],
        &[],
    )
    .await;
    assert_eq!(done.status, 303, "{}", String::from_utf8_lossy(&done.body));
    let session = done.cookies().join("; ");
    let info = send(
        console,
        "GET",
        "/auth/session",
        &[("Cookie", session.clone())],
        &[],
    )
    .await;
    assert_eq!(info.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
    (
        session,
        v["csrf_token"].as_str().expect("a CSRF token").to_owned(),
    )
}

/// A gRPC-web frame of `msg`.
pub(crate) fn frame(msg: &impl prost::Message) -> Vec<u8> {
    let body = msg.encode_to_vec();
    let mut out = vec![0u8];
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// A gRPC-web call whose response head has arrived and whose body the test reads later.
pub(crate) struct Stream {
    sock: TcpStream,
    raw: Vec<u8>,
    pub(crate) status: u16,
}

/// Opens a gRPC-web call to `path` as the signed-in browser.
pub(crate) async fn open_grpc_web(
    console: SocketAddr,
    path: &str,
    session: &str,
    csrf: &str,
    msg: &impl prost::Message,
) -> Stream {
    let headers = [
        ("Content-Type", "application/grpc-web+proto".to_owned()),
        ("Origin", format!("http://{console}")),
        ("Cookie", session.to_owned()),
        ("x-fort-csrf", csrf.to_owned()),
    ];
    let mut sock = TcpStream::connect(console).await.unwrap();
    sock.write_all(&request(console, "POST", path, &headers, &frame(msg)))
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
            .await
            .expect("the console answered")
            .unwrap();
        raw.extend_from_slice(&buf[..n]);
        if let Some((status, _, _)) = parse_head(&raw) {
            return Stream { sock, raw, status };
        }
        assert!(n > 0, "the console closed before answering");
    }
}

impl Stream {
    /// Reads until the server ends the response; the decoded body (frames, trailers last).
    pub(crate) async fn end(&mut self) -> Vec<u8> {
        self.sock.read_to_end(&mut self.raw).await.unwrap();
        reply_of(&self.raw).body
    }
}

/// The `grpc-status` in a gRPC-web body's trailer frame (flag `0x80`), if it has one.
pub(crate) fn grpc_status(body: &[u8]) -> Option<String> {
    let mut at = 0;
    while at + 5 <= body.len() {
        let len = u32::from_be_bytes(body[at + 1..at + 5].try_into().ok()?) as usize;
        let data = body.get(at + 5..at + 5 + len)?;
        if body[at] & 0x80 != 0 {
            let text = String::from_utf8_lossy(data);
            return text
                .lines()
                .find_map(|l| l.strip_prefix("grpc-status:"))
                .map(|v| v.trim().to_owned());
        }
        at += 5 + len;
    }
    None
}
