//! `ParseError` (design/02 §2.5) and its reason-code map (design/02 §8.2).

use fort_core::reason::{ReasonCode, codes};

/// Why an MCP request was refused. Every variant denies (ENF-011).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Body over `max_body_bytes`.
    #[error("body too large")]
    TooLarge,
    /// Not UTF-8.
    #[error("invalid utf-8")]
    Utf8,
    /// Byte-order mark.
    #[error("byte-order mark")]
    Bom,
    /// Data after the JSON value.
    #[error("trailing data")]
    TrailingData,
    /// Syntax error at a byte offset.
    #[error("syntax error at byte {offset}")]
    Syntax {
        /// The byte offset.
        offset: usize,
    },
    /// Duplicate object key (MCP-006).
    #[error("duplicate key")]
    DuplicateKey,
    /// Nesting over `max_depth`.
    #[error("too deep")]
    DepthExceeded,
    /// More than `max_members` values.
    #[error("too many values")]
    TooManyMembers,
    /// A string over `max_string_bytes`.
    #[error("string too long")]
    StringTooLong,
    /// A number above 2^53 − 1 in magnitude (MCP-007).
    #[error("number out of range")]
    NumberOutOfRange,
    /// NaN or infinity.
    #[error("non-finite number")]
    NonFiniteNumber,
    /// A lone UTF-16 surrogate escape.
    #[error("lone surrogate")]
    LoneSurrogate,
    /// Not a JSON-RPC message.
    #[error("not json-rpc")]
    NotJsonRpc,
    /// `jsonrpc` is not `"2.0"`.
    #[error("bad json-rpc version")]
    BadJsonRpcVersion,
    /// A malformed id.
    #[error("bad id")]
    BadId,
    /// A method over `max_method_len`.
    #[error("method too long")]
    MethodTooLong,
    /// An empty batch.
    #[error("empty batch")]
    EmptyBatch,
    /// More than `max_batch` items.
    #[error("batch too large")]
    BatchTooLarge,
    /// A batch under a revision without batches.
    #[error("batch not allowed")]
    BatchNotAllowed,
    /// `initialize` inside a batch.
    #[error("initialize in batch")]
    InitializeInBatch,
    /// `MCP-Protocol-Version` duplicated, empty or comma-separated.
    #[error("bad version header")]
    VersionHeader,
    /// An unsupported revision.
    #[error("unsupported version")]
    UnsupportedVersion(String),
    /// Missing or non-JSON content type.
    #[error("bad content type")]
    ContentType,
    /// A body on GET or DELETE.
    #[error("body on bodyless method")]
    BodyOnBodylessMethod,
    /// An HTTP method MCP does not use.
    #[error("http method")]
    HttpMethod,
    /// `tools/call` params not an object, name missing or not a string, arguments not an object.
    #[error("bad tools/call shape")]
    ToolCallShape,
    /// A tool name over `max_tool_name_len` or with forbidden characters.
    #[error("bad tool name")]
    ToolName,
    /// `tools/call` params keys other than `name`, `arguments`, `_meta`.
    #[error("unsupported tools/call params")]
    ToolCallParamsUnsupported,
    /// `tools/call` sent as a notification.
    #[error("tools/call notification")]
    ToolCallNotification,
    /// The body lands in a later task (M1 skeleton).
    #[error("not implemented")]
    NotImplemented,
}

impl ParseError {
    /// The reason code the gate denies with (design/02 §8.2). The match has no wildcard, so a new
    /// variant cannot compile without a code. `NotImplemented` (a body a later task fills) is an
    /// internal failure, still a deny (ENF-011).
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::TooLarge => codes::DENY_MCP_TOO_LARGE,
            Self::Utf8
            | Self::Bom
            | Self::TrailingData
            | Self::Syntax { .. }
            | Self::LoneSurrogate => codes::DENY_MCP_JSON,
            Self::DuplicateKey => codes::DENY_MCP_DUPLICATE_KEY,
            Self::DepthExceeded | Self::TooManyMembers | Self::StringTooLong => {
                codes::DENY_MCP_DEPTH
            }
            Self::NumberOutOfRange | Self::NonFiniteNumber => codes::DENY_MCP_NUMBER_RANGE,
            Self::NotJsonRpc | Self::BadJsonRpcVersion | Self::BadId | Self::MethodTooLong => {
                codes::DENY_MCP_JSONRPC
            }
            Self::EmptyBatch
            | Self::BatchTooLarge
            | Self::BatchNotAllowed
            | Self::InitializeInBatch => codes::DENY_MCP_BATCH,
            Self::VersionHeader | Self::UnsupportedVersion(_) => codes::DENY_MCP_VERSION,
            Self::ContentType => codes::DENY_MCP_CONTENT_TYPE,
            Self::BodyOnBodylessMethod | Self::HttpMethod => codes::DENY_HTTP_METHOD,
            Self::ToolCallShape
            | Self::ToolName
            | Self::ToolCallParamsUnsupported
            | Self::ToolCallNotification => codes::DENY_MCP_TOOL_CALL,
            Self::NotImplemented => codes::FAIL_INTERNAL,
        }
    }
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
