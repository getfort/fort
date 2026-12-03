//! Requests that reach the relay without passing the gate (impl-plan §2b): the test reads
//! `k_attest` as root (the VM's root can; this tests the relay's own checks, not an attacker who
//! holds the key), signs real claims with `fort_core::attest::sign` for a driver's real
//! identity, and sends them from the host to `<docker0>:7450`, the path the relay accepts.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

use fort_core::attest::{AttestKey, Claims, sign};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::driver::ident;
use crate::world::world;

const ATTEST_KEY: &str = fort_config::keys::ATTEST_KEY;
const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The relay's answer.
#[derive(Debug)]
pub struct Sent {
    pub status: u16,
    pub body: String,
}

/// sha256 of `bytes` as lowercase hex (`sha256sum`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("sha256sum");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(bytes)
        .expect("write");
    let out = child.wait_with_output().expect("sha256sum");
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace().next().unwrap_or("").to_owned()
}

/// A fresh ULID-shaped decision id, so the relay's replay cache never sees it twice.
fn decision_id() -> String {
    let hex = crate::world::random_hex(26);
    let mut id = String::new();
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        let b = u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0);
        let alphabet = if i == 0 { &CROCKFORD[..8] } else { CROCKFORD };
        id.push(char::from(alphabet[usize::from(b) % alphabet.len()]));
    }
    id
}

fn key() -> AttestKey {
    let bytes = Zeroizing::new(std::fs::read(ATTEST_KEY).expect("attest.key (root reads it)"));
    let secret: [u8; 32] = bytes.as_slice().try_into().expect("a 32-byte attest key");
    AttestKey::new(Zeroizing::new(secret))
}

/// A valid `x-fort-attest` for `project/agent`'s live sandbox: an allow of `POST path` with
/// exactly `body`.
pub fn attest(agent: &str, path: &str, body: &[u8]) -> String {
    let (aid, generation, sid) = ident(agent);
    let key = key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let claims: Claims = serde_json::from_value(json!({
        "v": 1, "kid": key.kid(), "ts": now, "did": decision_id(), "sid": sid, "aid": aid,
        "gen": generation, "m": "POST", "p": path, "q": "", "bh": sha256_hex(body), "vd": "allow"
    }))
    .expect("claims");
    sign(&key, &claims).expect("sign").header_value
}

/// The MAC part of an attestation (`v1.<claims>.<mac>`).
pub fn signature_of(header: &str) -> &str {
    header.rsplit('.').next().unwrap_or("")
}

/// A `tools/call` body.
pub fn call_body(tool: &str, args: &Value) -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": tool, "arguments": args}})
    .to_string()
    .into_bytes()
}

/// One POST to `<docker0>:7450<path>` from the host, with `headers` and `body`.
pub fn post(path: &str, headers: &[(&str, &str)], body: &[u8]) -> Sent {
    let addr = format!("{}:7450", world().docker0);
    let mut s = TcpStream::connect(&addr).unwrap_or_else(|e| panic!("connect {addr}: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(30)))
        .expect("timeout");
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\n");
    head.push_str(
        "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n",
    );
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    let _ = write!(
        head,
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).expect("write");
    s.write_all(body).expect("write body");
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    Sent { status, body }
}

/// A validly attested `tools/call` of `tool` on `server` as `project/agent`, plus `headers`.
pub fn signed_call(
    agent: &str,
    server: &str,
    tool: &str,
    args: &Value,
    headers: &[(&str, &str)],
) -> Sent {
    let path = format!("/tools/{server}/mcp");
    let body = call_body(tool, args);
    let att = attest(agent, &path, &body);
    let mut all = vec![("x-fort-attest", att.as_str())];
    all.extend_from_slice(headers);
    post(&path, &all, &body)
}

/// Requires the relay's own refusal `code` (`RelayError::code()` in `fort-toolhost`): a 4xx whose
/// body is exactly the relay's `{"error": code, "relay": "fort"}`, not another layer's refusal.
pub fn assert_refused(sent: &Sent, code: &str, what: &str) {
    let body: Value = serde_json::from_str(sent.body.trim()).unwrap_or_default();
    let exact = body == json!({"error": code, "relay": "fort"});
    assert!(
        (400..500).contains(&sent.status) && exact,
        "{what}: want {code}, got {} {}",
        sent.status,
        sent.body
    );
}
