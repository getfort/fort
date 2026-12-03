//! The RFC 8785 (JCS) canonical call and `canonical_call` (design/02 §5.5, MCP-002, MCP-003).

use fort_core::mcp::{CanonicalCall, ServerRef};
use serde_json::{Map, Number, Value};

use crate::error::ParseError;
use crate::json::JsonValue;
use crate::toolcall::McpToolCall;

/// The JCS bytes of `{"arguments", "server", "tool"}`. The server comes only from `server`, built
/// from the request target, never from the body (MCP-002); its host and scheme are lowercased.
/// The JSON-RPC `id` and `params._meta` are not part of `call`, so they cannot enter (MCP-003).
/// Serialised with `serde_jcs` and wrapped by `CanonicalCall::from_jcs`, which re-checks that the
/// bytes are their own JCS form and that every number is within ±2^53 − 1; a value JCS cannot
/// hold exactly is `NumberOutOfRange` (MCP-007), never a canonical form.
pub fn canonical_call(server: &ServerRef, call: &McpToolCall) -> Result<CanonicalCall, ParseError> {
    let mut target = Map::new();
    target.insert(
        "host".into(),
        Value::String(server.host.to_ascii_lowercase()),
    );
    target.insert("path".into(), Value::String(server.path.clone()));
    target.insert("port".into(), Value::Number(server.port.into()));
    target.insert(
        "scheme".into(),
        Value::String(server.scheme.to_ascii_lowercase()),
    );
    let mut value = Map::new();
    value.insert("arguments".into(), to_serde(&call.arguments)?);
    value.insert("server".into(), Value::Object(target));
    value.insert("tool".into(), Value::String(call.name.clone()));
    let bytes =
        serde_jcs::to_vec(&Value::Object(value)).map_err(|_| ParseError::NumberOutOfRange)?;
    CanonicalCall::from_jcs(bytes).map_err(|_| ParseError::NumberOutOfRange)
}

/// The same value as a `serde_json::Value` (JCS sorts the members).
fn to_serde(v: &JsonValue) -> Result<Value, ParseError> {
    Ok(match v {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(b) => Value::Bool(*b),
        JsonValue::Number(n) => {
            Value::Number(Number::from_f64(*n).ok_or(ParseError::NonFiniteNumber)?)
        }
        JsonValue::String(s) => Value::String(s.clone()),
        JsonValue::Array(items) => {
            Value::Array(items.iter().map(to_serde).collect::<Result<_, _>>()?)
        }
        JsonValue::Object(members) => Value::Object(
            members
                .iter()
                .map(|(k, v)| Ok((k.clone(), to_serde(v)?)))
                .collect::<Result<_, ParseError>>()?,
        ),
    })
}

#[cfg(test)]
#[path = "canonical_tests.rs"]
mod tests;
