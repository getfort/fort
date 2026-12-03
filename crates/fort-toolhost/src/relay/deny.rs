//! Step 7a: the relay's own answer to a handshake denial (design/10 §3.7, ENF-005, ENF-024). It
//! never forwards and never reads the body: everything comes from the MAC-protected stamp.
//!
//! Steps 9 and 15, and a stop's cut: a stopped agent's handshake-only POST that the gate allowed
//! just before the stop gets the same answer, with the stop's code, instead of `403
//! relay_agent_stopped` (ENF-024, owner decision on #446). Only then is the body classified,
//! after the gate attested it; it is still never forwarded.

use fort_core::approval::{StopScope, StopSwitch};
use fort_core::attest::{DenyStamp, JsonRpcIds, RpcId};
use fort_core::ids::AgentId;
use fort_core::reason::{ReasonClass, ReasonCode, codes};
use hyper::{Response, StatusCode, header};
use serde_json::{Value, json};

use super::body::{RelayBody, empty, full};

/// The JSON-RPC error code of a Fort denial (design/02 §8.4 item 6).
const CODE: i64 = -32050;

/// The words for the reason class (design/02 §8.1; plan decision 6).
fn text(class: ReasonClass) -> &'static str {
    match class {
        ReasonClass::Stop => "agent stopped",
        ReasonClass::Fail => "Fort could not decide, retry later",
        // A gate stamp never carries `ask` (verify refuses it); it reads as a denial anyway.
        ReasonClass::Deny | ReasonClass::Ask => "request denied by policy",
    }
}

/// The methods an MCP client sends before it can call a tool (ENF-024, design/02 §8.4 item 6).
const HANDSHAKE: [&str; 3] = ["initialize", "notifications/initialized", "tools/list"];

fn error(rc: &ReasonCode, id: &RpcId) -> Value {
    let (class, rc) = (rc.class(), rc.as_str());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": CODE,
            "message": format!("Fort Warden: {} ({rc})", text(class)),
            "data": { "reason_code": rc },
        },
    })
}

/// `ids` null → 202 with no body; one id → 200 with one error; a batch → 200 with the errors in
/// order.
pub(crate) fn answer(stamp: &DenyStamp) -> Response<RelayBody> {
    reply(&stamp.rc, &stamp.ids)
}

/// A stopped agent's refused request, answered as the gate's deny stamp would be when it is a
/// handshake-only body; `None` keeps `403 relay_agent_stopped`. The code is the stop in effect
/// now; one released since the refusal is answered `arc_stop_agent`.
pub(crate) fn stopped(
    stop: &dyn StopSwitch,
    agent: AgentId,
    body: &[u8],
) -> Option<Response<RelayBody>> {
    let ids = handshake_ids(body)?;
    let rc = match stop.is_stopped(agent) {
        Some(StopScope::All) => codes::STOP_ALL,
        Some(StopScope::Agent(_)) | None => codes::STOP_AGENT,
    };
    Some(reply(&rc, &ids))
}

/// The request ids of a body that holds at least one JSON-RPC item and only `initialize`,
/// `notifications/initialized` or `tools/list` items (ENF-024): in body order, `One` for a single
/// request, `Batch` for a batch, `Null` when every item is a notification. Anything else, a
/// response or an id the gate would not read (neither a string nor an integral number within
/// ±2^53 − 1) included, is `None`.
fn handshake_ids(body: &[u8]) -> Option<JsonRpcIds> {
    let (items, batch) = match serde_json::from_slice::<Value>(body).ok()? {
        Value::Array(items) => (items, true),
        item @ Value::Object(_) => (vec![item], false),
        _ => return None,
    };
    let mut ids = Vec::new();
    for item in &items {
        let Value::Object(m) = item else { return None };
        let method = m.get("method").and_then(Value::as_str)?;
        let rpc = m.get("jsonrpc").and_then(Value::as_str);
        if rpc != Some("2.0")
            || !HANDSHAKE.contains(&method)
            || m.contains_key("result")
            || m.contains_key("error")
        {
            return None;
        }
        match m.get("id") {
            None => {}
            Some(Value::String(s)) => ids.push(RpcId::Str(s.clone())),
            Some(Value::Number(n)) => ids.push(RpcId::Int(int_id(n)?)),
            Some(_) => return None,
        }
    }
    if items.is_empty() {
        return None;
    }
    Some(if ids.is_empty() {
        JsonRpcIds::Null
    } else if batch {
        JsonRpcIds::Batch(ids)
    } else {
        JsonRpcIds::One(ids.pop()?)
    })
}

/// The largest id magnitude the gate accepts, 2^53 − 1 (`fort-warden-inspect`'s `request_id`).
const MAX_INT_ID: f64 = 9_007_199_254_740_991.0;

/// A number id as the gate reads it: integral and within ±2^53 − 1, however it is written (`7`,
/// `1e3`, `1.0`, `-0`); anything else is `None`, which keeps the 403.
fn int_id(n: &serde_json::Number) -> Option<i64> {
    // As the gate's parser does: −0 + 0 = +0, so every spelling of zero reads as 0.
    let f = n.as_f64()? + 0.0;
    if f.abs() > MAX_INT_ID {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "within ±2^53 an integral double converts to i64 and back exactly; the round trip \
                  refuses any fraction, as the gate's does"
    )]
    let (i, back) = (f as i64, (f as i64) as f64);
    (back.to_bits() == f.to_bits()).then_some(i)
}

/// `ids` null → 202 with no body; one id → 200 with one error; a batch → 200 with the errors in
/// order.
fn reply(rc: &ReasonCode, ids: &JsonRpcIds) -> Response<RelayBody> {
    let body = match ids {
        JsonRpcIds::Null => {
            let mut r = Response::new(empty());
            *r.status_mut() = StatusCode::ACCEPTED;
            return r;
        }
        JsonRpcIds::One(id) => error(rc, id),
        JsonRpcIds::Batch(ids) => Value::Array(ids.iter().map(|id| error(rc, id)).collect()),
    };
    let mut r = Response::new(full(body.to_string()));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    r
}
