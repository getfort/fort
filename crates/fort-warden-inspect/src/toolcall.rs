//! `McpToolCall` extraction from a `tools/call` request (design/02 §5.4).

use crate::error::ParseError;
use crate::json::JsonValue;
use crate::limits::ParseLimits;

/// A `tools/call` request's tool and arguments.
#[derive(Clone, Debug, PartialEq)]
pub struct McpToolCall {
    /// `params.name`.
    pub name: String,
    /// `params.arguments`: always an object (absent → `{}`; `null` or a non-object is
    /// `ParseError::ToolCallShape`).
    pub arguments: JsonValue,
}

/// The `params` keys a `tools/call` may carry (ENF-021, R18): any other could change what the
/// server does without changing the grant hash.
const PARAMS_KEYS: [&str; 3] = ["name", "arguments", "_meta"];

/// The call in a `tools/call` request's `params` (absent, `null` or any JSON value).
pub(crate) fn extract(
    params: Option<JsonValue>,
    limits: &ParseLimits,
) -> Result<McpToolCall, ParseError> {
    let Some(JsonValue::Object(members)) = params else {
        return Err(ParseError::ToolCallShape);
    };
    if members
        .iter()
        .any(|(k, _)| !PARAMS_KEYS.contains(&k.as_str()))
    {
        return Err(ParseError::ToolCallParamsUnsupported);
    }
    let (mut name, mut arguments) = (None, None);
    for (k, v) in members {
        match k.as_str() {
            "name" => name = Some(v),
            "arguments" => arguments = Some(v),
            _ => {}
        }
    }
    let Some(JsonValue::String(name)) = name else {
        return Err(ParseError::ToolCallShape);
    };
    if !valid_name(&name, limits.max_tool_name_len) {
        return Err(ParseError::ToolName);
    }
    let arguments = match arguments {
        None => JsonValue::Object(Vec::new()),
        Some(object @ JsonValue::Object(_)) => object,
        Some(_) => return Err(ParseError::ToolCallShape),
    };
    Ok(McpToolCall { name, arguments })
}

/// `^[A-Za-z0-9_.-]{1,max}$`, the MCP tool-name rule.
fn valid_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[cfg(test)]
#[path = "toolcall_tests.rs"]
mod tests;
