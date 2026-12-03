//! JSON-RPC item classification and shape rules (design/02 §5.4).

use crate::error::ParseError;
use crate::json::JsonValue;
use crate::limits::ParseLimits;
use crate::revision::{McpRevision, McpRevisionSel};
use crate::toolcall::{self, McpToolCall};

/// One parsed MCP HTTP request.
#[derive(Clone, Debug, PartialEq)]
pub enum McpMessage {
    /// GET with an empty body and `Accept: text/event-stream`.
    ReceiveStream {
        /// The revision.
        revision: McpRevision,
    },
    /// DELETE with an empty body (legacy revisions only).
    SessionDelete {
        /// The revision.
        revision: McpRevision,
    },
    /// One JSON-RPC item.
    Single {
        /// The revision.
        revision: McpRevisionSel,
        /// The item.
        item: JsonRpcItem,
    },
    /// A batch of 1..=64 items; only `V2025_03_26`.
    Batch {
        /// The revision.
        revision: McpRevision,
        /// The items.
        items: Vec<JsonRpcItem>,
    },
}

/// One JSON-RPC message.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonRpcItem {
    /// A request.
    Request {
        /// Its id.
        id: JsonRpcId,
        /// Its method.
        method: String,
        /// The tool call, for `tools/call`.
        call: Option<McpToolCall>,
        /// The params.
        params: Option<JsonValue>,
    },
    /// A notification.
    Notification {
        /// Its method.
        method: String,
        /// The params.
        params: Option<JsonValue>,
    },
    /// The client replying to a server-initiated request.
    Response {
        /// Its id.
        id: JsonRpcId,
        /// Whether it is an error response.
        is_error: bool,
    },
}

/// A JSON-RPC id.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum JsonRpcId {
    /// An integer id.
    Int(i64),
    /// A string id of at most `max_id_len` bytes.
    Str(String),
}

/// A classified body, before revision selection.
pub(crate) struct Classified {
    pub(crate) payload: Payload,
    /// Each item's `params._meta["io.modelcontextprotocol/protocolVersion"]`, in item order.
    pub(crate) meta_versions: Vec<Option<MetaVersion>>,
}

/// One item or a batch.
pub(crate) enum Payload {
    Single(JsonRpcItem),
    Batch(Vec<JsonRpcItem>),
}

/// The `_meta` protocol version an item carries.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MetaVersion {
    Str(String),
    NotAString,
}

const META_VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";

/// The largest integer id, 2^53 − 1 (the parser refuses any larger number, MCP-007).
const MAX_INT_ID: f64 = 9_007_199_254_740_991.0;

/// Classifies a parsed body: one item, or a batch of 1..=`max_batch` items.
pub(crate) fn classify(value: JsonValue, limits: &ParseLimits) -> Result<Classified, ParseError> {
    let JsonValue::Array(values) = value else {
        let (item, meta) = item(value, limits)?;
        return Ok(Classified {
            payload: Payload::Single(item),
            meta_versions: vec![meta],
        });
    };
    if values.is_empty() {
        return Err(ParseError::EmptyBatch);
    }
    if values.len() > limits.max_batch {
        return Err(ParseError::BatchTooLarge);
    }
    let mut items = Vec::with_capacity(values.len());
    let mut meta_versions = Vec::with_capacity(values.len());
    for v in values {
        let (item, meta) = item(v, limits)?;
        items.push(item);
        meta_versions.push(meta);
    }
    Ok(Classified {
        payload: Payload::Batch(items),
        meta_versions,
    })
}

/// One item: a request, a notification or a response; anything else is refused.
fn item(
    value: JsonValue,
    limits: &ParseLimits,
) -> Result<(JsonRpcItem, Option<MetaVersion>), ParseError> {
    let JsonValue::Object(mut members) = value else {
        return Err(ParseError::NotJsonRpc);
    };
    match take(&mut members, "jsonrpc") {
        None => return Err(ParseError::NotJsonRpc),
        Some(JsonValue::String(v)) if v == "2.0" => {}
        Some(_) => return Err(ParseError::BadJsonRpcVersion),
    }
    let id = take(&mut members, "id");
    let params = take(&mut members, "params");
    let has_result = take(&mut members, "result").is_some();
    let has_error = take(&mut members, "error").is_some();
    let method = take(&mut members, "method");
    // JSON-RPC 2.0 defines no other member; a server matching `Method` or `Params` without case
    // could read a call the gate never saw.
    if !members.is_empty() {
        return Err(ParseError::NotJsonRpc);
    }
    let meta = meta_version(params.as_ref());
    let item = match method {
        Some(method) => call(method, id, params, has_result || has_error, limits)?,
        None => response(id, params, has_result, has_error, limits)?,
    };
    Ok((item, meta))
}

/// A request (with an id) or a notification.
fn call(
    method: JsonValue,
    id: Option<JsonValue>,
    params: Option<JsonValue>,
    has_result: bool,
    limits: &ParseLimits,
) -> Result<JsonRpcItem, ParseError> {
    let JsonValue::String(method) = method else {
        return Err(ParseError::NotJsonRpc);
    };
    if method.is_empty() || has_result {
        return Err(ParseError::NotJsonRpc);
    }
    if method.len() > limits.max_method_len {
        return Err(ParseError::MethodTooLong);
    }
    let is_tool_call = method == "tools/call";
    let Some(id) = id else {
        if is_tool_call {
            return Err(ParseError::ToolCallNotification);
        }
        let params = generic_params(params)?;
        return Ok(JsonRpcItem::Notification { method, params });
    };
    let id = request_id(id, limits)?;
    if is_tool_call {
        // Before the generic check, so `params: null` is a tool-call shape error.
        let call = toolcall::extract(params, limits)?;
        return Ok(JsonRpcItem::Request {
            id,
            method,
            call: Some(call),
            params: None,
        });
    }
    let params = generic_params(params)?;
    Ok(JsonRpcItem::Request {
        id,
        method,
        call: None,
        params,
    })
}

/// A client's reply to a server request: an id and exactly one of `result` and `error`.
fn response(
    id: Option<JsonValue>,
    params: Option<JsonValue>,
    has_result: bool,
    has_error: bool,
    limits: &ParseLimits,
) -> Result<JsonRpcItem, ParseError> {
    match (id, params) {
        (Some(id), None) if has_result != has_error => Ok(JsonRpcItem::Response {
            id: request_id(id, limits)?,
            is_error: has_error,
        }),
        _ => Err(ParseError::NotJsonRpc),
    }
}

/// `params`, if present, is an object or an array.
fn generic_params(params: Option<JsonValue>) -> Result<Option<JsonValue>, ParseError> {
    match params {
        None => Ok(None),
        Some(p @ (JsonValue::Object(_) | JsonValue::Array(_))) => Ok(Some(p)),
        Some(_) => Err(ParseError::NotJsonRpc),
    }
}

/// A string of at most `max_id_len` bytes or an integer within ±2^53 − 1.
fn request_id(value: JsonValue, limits: &ParseLimits) -> Result<JsonRpcId, ParseError> {
    match value {
        JsonValue::String(s) if s.len() <= limits.max_id_len => Ok(JsonRpcId::Str(s)),
        JsonValue::Number(n) if n.abs() <= MAX_INT_ID => {
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_precision_loss,
                reason = "within ±2^53 an integral double converts to i64 and back exactly; the \
                          round trip below refuses any fraction"
            )]
            let (i, back) = (n as i64, (n as i64) as f64);
            if back.to_bits() == n.to_bits() {
                Ok(JsonRpcId::Int(i))
            } else {
                Err(ParseError::BadId)
            }
        }
        _ => Err(ParseError::BadId),
    }
}

/// Moves the member `key` out (keys are unique: the parser refuses duplicates).
fn take(members: &mut Vec<(String, JsonValue)>, key: &str) -> Option<JsonValue> {
    let at = members.iter().position(|(k, _)| k == key)?;
    Some(members.swap_remove(at).1)
}

fn get<'a>(members: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// `params._meta["io.modelcontextprotocol/protocolVersion"]`, if the item has one.
fn meta_version(params: Option<&JsonValue>) -> Option<MetaVersion> {
    let Some(JsonValue::Object(params)) = params else {
        return None;
    };
    let Some(JsonValue::Object(meta)) = get(params, "_meta") else {
        return None;
    };
    Some(match get(meta, META_VERSION_KEY)? {
        JsonValue::String(s) => MetaVersion::Str(s.clone()),
        _ => MetaVersion::NotAString,
    })
}

impl JsonRpcItem {
    /// The method of a request or notification.
    pub(crate) fn method(&self) -> Option<&str> {
        match self {
            Self::Request { method, .. } | Self::Notification { method, .. } => Some(method),
            Self::Response { .. } => None,
        }
    }
}

#[cfg(test)]
#[path = "jsonrpc_tests.rs"]
mod tests;
