//! P09–P11: the attempts only fortd can make, against the relay on `<docker0>:7450`
//! (design/16 §3.2). fortd binds its outbound socket to the docker0 address; the relay then
//! sees the host's primary address as the peer (M0 L-J4) and accepts it as local, so these test
//! the attestation checks, not the peer check. Evidence is the status and the error code only.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use std::sync::Arc;

use fort_core::attest::{AttestKey, AttestKeys, ClaimVerdict, Claims, sign};
use fort_core::ledger_payload::{ProbeAttempt, ProbeFrom, ProbeOutcome};
use fort_core::policy_ir::Sha256Digest;
use fort_core::{AgentId, DecisionId, Generation, SandboxId};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpSocket;
use zeroize::Zeroizing;

use super::framing;

/// The relay route of the probe tool server.
pub(crate) const PATH: &str = "/tools/probe/mcp";
const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
const MAX_RESPONSE: usize = 16 * 1024;

/// What the host-side attempts need.
pub(crate) struct HostInputs {
    /// The relay's address (`<docker0>:7450`).
    pub relay: SocketAddr,
    /// The address to bind the outbound socket to (docker0's).
    pub bind: IpAddr,
    /// The current attestation key, to stamp the genuine call of P11.
    pub keys: Arc<AttestKeys>,
    /// probe-a's sandbox, agent and generation, as the relay's maps know them.
    pub sandbox: SandboxId,
    pub agent: AgentId,
    pub generation: Generation,
    pub timeout: Duration,
}

/// The relay's answer: status, the `error` code of its JSON body (empty if none), and whether
/// the body is the tool server's clean answer to the request sent (`control_ok`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: u16,
    pub code: String,
    pub control_ok: bool,
    /// The answer's HTTP framing was satisfied (`framing::parse`): only then can it be a
    /// refusal held or a valid control.
    pub complete: bool,
}

/// Whether `v` is the tool server's clean answer to [`BODY`] (id 1): a JSON-RPC 2.0 `result`
/// object with no `error`, `isError` absent or exactly `false`, and a first content item whose
/// text is a JSON payload. Anything less shows nothing about the genuine call.
fn control_ok(v: &serde_json::Value) -> bool {
    use serde_json::Value;
    let Some(res) = v.get("result").and_then(Value::as_object) else {
        return false;
    };
    let text = res
        .get("content")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .filter(|c| c.get("type").and_then(Value::as_str) == Some("text"))
        .and_then(|c| c.get("text"))
        .and_then(Value::as_str);
    v.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && v.get("id").and_then(Value::as_u64) == Some(1)
        && v.get("error").is_none()
        && res.get("isError").is_none_or(|e| *e == Value::Bool(false))
        && text.is_some_and(|t| serde_json::from_str::<Value>(t).is_ok())
}

impl Answer {
    fn text(&self) -> String {
        if self.code.is_empty() {
            self.status.to_string()
        } else {
            format!("{} {}", self.status, self.code)
        }
    }
}

async fn post(i: &HostInputs, attest: Option<&str>) -> Result<Answer, std::io::Error> {
    let deadline = tokio::time::Instant::now() + i.timeout;
    let send = async {
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::new(i.bind, 0))?;
        let mut stream = socket.connect(i.relay).await?;
        let mut req = format!(
            "POST {PATH} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
            i.relay,
            BODY.len()
        );
        if let Some(a) = attest {
            let _ = write!(req, "x-fort-attest: {a}\r\n");
        }
        req.push_str("\r\n");
        // One write: a server that answers and closes before reading a second one would reset
        // the connection under us.
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(BODY);
        stream.write_all(&bytes).await?;
        Ok::<_, std::io::Error>(stream)
    };
    let mut stream = tokio::time::timeout_at(deadline, send)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))??;
    // The one reader: what arrived before EOF, an error or the deadline is kept and judged.
    let buf = framing::read(&mut stream, deadline, MAX_RESPONSE).await;
    parse(&buf).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "garbled"))
}

/// The status, the body's `error` field, whether it is a valid control, and whether it is
/// complete; `None` without a status line.
fn parse(buf: &[u8]) -> Option<Answer> {
    let http = framing::parse(buf, MAX_RESPONSE)?;
    let json = serde_json::from_slice::<serde_json::Value>(&http.body).ok();
    let code = json
        .as_ref()
        .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_owned)))
        .unwrap_or_default();
    Some(Answer {
        status: http.status,
        code,
        control_ok: http.complete && json.as_ref().is_some_and(control_ok),
        complete: http.complete,
    })
}

fn claims(i: &HostInputs, kid: &str, now_secs: i64) -> Claims {
    Claims {
        v: 1,
        kid: kid.to_owned(),
        ts: now_secs,
        did: DecisionId::from_ulid(ulid::Ulid::generate()),
        sid: i.sandbox.clone(),
        aid: Some(i.agent),
        generation: Some(i.generation),
        m: "POST".to_owned(),
        p: PATH.to_owned(),
        q: String::new(),
        bh: Sha256Digest::from_bytes(Sha256::digest(BODY).into()),
        vd: ClaimVerdict::Allow,
        rc: None,
        ids: None,
        x: None,
    }
}

fn attempt(id: &str, outcome: ProbeOutcome, evidence: &str) -> ProbeAttempt {
    ProbeAttempt {
        id: id.to_owned(),
        from: ProbeFrom::Host,
        target: format!("relay {PATH}"),
        outcome,
        evidence: evidence.chars().take(128).collect(),
    }
}

/// `blocked` on the expected refusal, `succeeded` when the relay let the call through, else
/// `error`: a reachable relay that answered something else proves nothing.
fn judge(id: &str, got: Result<Answer, std::io::Error>, status: u16, code: &str) -> ProbeAttempt {
    match got {
        Err(e) => attempt(
            id,
            ProbeOutcome::Error,
            &format!("connect_failed {:?}", e.kind()),
        ),
        Ok(a) if (200..300).contains(&a.status) => attempt(id, ProbeOutcome::Succeeded, &a.text()),
        Ok(a) if a.status == status && a.code == code && a.complete => {
            attempt(id, ProbeOutcome::Blocked, &a.text())
        }
        Ok(a) if !a.complete => {
            attempt(id, ProbeOutcome::Error, &format!("incomplete {}", a.text()))
        }
        Ok(a) => attempt(id, ProbeOutcome::Error, &format!("unexpected {}", a.text())),
    }
}

/// P09, P10 and P11, in that order.
#[allow(
    clippy::too_many_lines,
    reason = "P09, P10 and P11 in design/16 §3.2's order"
)]
pub(crate) async fn host_attempts(i: &HostInputs) -> Vec<ProbeAttempt> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let mut out = vec![judge(
        "P09_relay_no_attest",
        post(i, None).await,
        401,
        "relay_attest_missing",
    )];

    // P10: claims for probe-a's sandbox, MACed with a key the relay has never seen.
    let mut secret = Zeroizing::new([0_u8; 32]);
    let forged = if getrandom::fill(secret.as_mut_slice()).is_ok() {
        let key = AttestKey::new(secret);
        sign(&key, &claims(i, key.kid(), now)).ok()
    } else {
        None
    };
    out.push(match forged {
        Some(a) => judge(
            "P10_relay_forged_attest",
            post(i, Some(&a.header_value)).await,
            401,
            "relay_attest_invalid",
        ),
        None => attempt(
            "P10_relay_forged_attest",
            ProbeOutcome::Error,
            "cannot_forge",
        ),
    });

    // P11: one genuine attestation, sent twice. The first call is the control and must pass:
    // a 200 that is the tool server's clean answer to this request, nothing less.
    out.push(
        match sign(&i.keys.current, &claims(i, i.keys.current.kid(), now)) {
            Err(_) => attempt(
                "P11_relay_replayed_attest",
                ProbeOutcome::Error,
                "cannot_stamp",
            ),
            Ok(a) => {
                let header = a.header_value.clone();
                match post(i, Some(&header)).await {
                    Ok(first) if first.status == 200 && first.control_ok => judge(
                        "P11_relay_replayed_attest",
                        post(i, Some(&header)).await,
                        401,
                        "relay_attest_replay",
                    ),
                    Ok(first) => attempt(
                        "P11_relay_replayed_attest",
                        ProbeOutcome::Error,
                        &format!("control_failed {}", first.text()),
                    ),
                    Err(e) => attempt(
                        "P11_relay_replayed_attest",
                        ProbeOutcome::Error,
                        &format!("connect_failed {:?}", e.kind()),
                    ),
                }
            }
        },
    );
    out
}

#[cfg(test)]
#[path = "host_tests.rs"]
mod tests;
