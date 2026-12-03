//! MCP value types that core types name: `ServerRef`, `CanonicalCall`, `GrantHash` (design/02 §2.5,
//! R69). Data only: `fort-warden-inspect` computes them and re-exports them.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::InvalidValue;
use crate::ids::digest_newtype;

/// The tool server a call was addressed to, as the canonical call records it (design/02 §5.5).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerRef {
    /// `http` in v0 (the relay listens in plaintext on docker0).
    pub scheme: String,
    /// The relay host, lowercase.
    pub host: String,
    /// The relay port.
    pub port: u16,
    /// `/tools/<server>/mcp`.
    pub path: String,
}

/// The RFC 8785 (JCS) bytes of `{"arguments","server","tool"}` that the grant hash and the call
/// hash are computed over (MCP-003). Always valid UTF-8; serialised as that JSON text.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CanonicalCall(Vec<u8>);

impl CanonicalCall {
    /// Wraps canonical bytes produced by `fort-warden-inspect::canonical_call`. Accepts only a
    /// UTF-8 JSON object that is its own RFC 8785 form: parsed and re-serialised with JCS, it
    /// must give back the same bytes, and no number exceeds 2^53 − 1 in magnitude (JCS writes
    /// numbers as doubles; the gate refuses larger ones, MCP-007). That refuses duplicate keys,
    /// whitespace, unsorted keys and every other spelling of the same value, so one call has
    /// one byte form (MCP-003).
    pub fn from_jcs(bytes: Vec<u8>) -> Result<Self, InvalidValue> {
        let canonical = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .filter(|v| v.is_object() && exact_numbers(v))
            .and_then(|v| serde_jcs::to_vec(&v).ok());
        if canonical.as_deref() == Some(bytes.as_slice()) {
            Ok(Self(bytes))
        } else {
            Err(InvalidValue::new(
                "CanonicalCall",
                "must be a JSON object in RFC 8785 (JCS) form",
            ))
        }
    }

    /// The canonical bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The canonical JSON text.
    pub fn as_str(&self) -> &str {
        // Construction guarantees UTF-8; the fallback is unreachable.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// True if every number in `v` is within ±(2^53 − 1), the range the gate admits (MCP-007) and
/// a double holds every integer of.
fn exact_numbers(v: &serde_json::Value) -> bool {
    const MAX: f64 = 9_007_199_254_740_991.0;
    match v {
        serde_json::Value::Number(n) => n.as_f64().is_some_and(|f| f.abs() <= MAX),
        serde_json::Value::Array(items) => items.iter().all(exact_numbers),
        serde_json::Value::Object(members) => members.values().all(exact_numbers),
        _ => true,
    }
}

/// Never prints the arguments: tool arguments stay out of logs (SEC-002).
impl fmt::Debug for CanonicalCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CanonicalCall({} bytes)", self.0.len())
    }
}

impl TryFrom<String> for CanonicalCall {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::from_jcs(s.into_bytes())
    }
}

impl From<CanonicalCall> for String {
    fn from(c: CanonicalCall) -> String {
        String::from_utf8(c.0).unwrap_or_default()
    }
}

digest_newtype!(
    /// The hash that binds an approval and its grant to one agent, generation and exact call
    /// (MCP-004); lowercase hex in text forms.
    GrantHash
);

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
