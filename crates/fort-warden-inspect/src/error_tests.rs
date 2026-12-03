use fort_core::reason::codes;

use super::ParseError;
use crate::limits::ParseLimits;

#[test]
fn parse_errors_map_to_reason_codes() {
    // design/02 §8.2, one row per variant.
    let cases = [
        (ParseError::TooLarge, codes::DENY_MCP_TOO_LARGE),
        (ParseError::Utf8, codes::DENY_MCP_JSON),
        (ParseError::Bom, codes::DENY_MCP_JSON),
        (ParseError::TrailingData, codes::DENY_MCP_JSON),
        (ParseError::Syntax { offset: 3 }, codes::DENY_MCP_JSON),
        (ParseError::LoneSurrogate, codes::DENY_MCP_JSON),
        (ParseError::DuplicateKey, codes::DENY_MCP_DUPLICATE_KEY),
        (ParseError::DepthExceeded, codes::DENY_MCP_DEPTH),
        (ParseError::TooManyMembers, codes::DENY_MCP_DEPTH),
        (ParseError::StringTooLong, codes::DENY_MCP_DEPTH),
        (ParseError::NumberOutOfRange, codes::DENY_MCP_NUMBER_RANGE),
        (ParseError::NonFiniteNumber, codes::DENY_MCP_NUMBER_RANGE),
        (ParseError::NotJsonRpc, codes::DENY_MCP_JSONRPC),
        (ParseError::BadJsonRpcVersion, codes::DENY_MCP_JSONRPC),
        (ParseError::BadId, codes::DENY_MCP_JSONRPC),
        (ParseError::MethodTooLong, codes::DENY_MCP_JSONRPC),
        (ParseError::EmptyBatch, codes::DENY_MCP_BATCH),
        (ParseError::BatchTooLarge, codes::DENY_MCP_BATCH),
        (ParseError::BatchNotAllowed, codes::DENY_MCP_BATCH),
        (ParseError::InitializeInBatch, codes::DENY_MCP_BATCH),
        (ParseError::VersionHeader, codes::DENY_MCP_VERSION),
        (
            ParseError::UnsupportedVersion("2099-01-01".into()),
            codes::DENY_MCP_VERSION,
        ),
        (ParseError::ContentType, codes::DENY_MCP_CONTENT_TYPE),
        (ParseError::BodyOnBodylessMethod, codes::DENY_HTTP_METHOD),
        (ParseError::HttpMethod, codes::DENY_HTTP_METHOD),
        (ParseError::ToolCallShape, codes::DENY_MCP_TOOL_CALL),
        (ParseError::ToolName, codes::DENY_MCP_TOOL_CALL),
        (
            ParseError::ToolCallParamsUnsupported,
            codes::DENY_MCP_TOOL_CALL,
        ),
        (ParseError::ToolCallNotification, codes::DENY_MCP_TOOL_CALL),
        (ParseError::NotImplemented, codes::FAIL_INTERNAL),
    ];
    for (err, code) in cases {
        assert_eq!(err.reason_code(), code, "{err:?}");
    }
}

#[test]
fn parse_limits_defaults_match_design() {
    // design/02 §2.5 and §9.
    assert_eq!(
        ParseLimits::default(),
        ParseLimits {
            max_body_bytes: 1_048_576,
            max_depth: 64,
            max_batch: 64,
            max_string_bytes: 1_048_576,
            max_members: 100_000,
            max_method_len: 128,
            max_tool_name_len: 128,
            max_id_len: 256,
        }
    );
}
