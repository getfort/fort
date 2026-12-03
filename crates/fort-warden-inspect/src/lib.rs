//! Warden's pure MCP inspection: JSON-RPC parsing, canonicalisation, grant and call hashes. No I/O and no async runtime (ARC-003).
//!
//! Architecture §B; module layout design/02 §14. `ServerRef`, `CanonicalCall` and `GrantHash`
//! are `fort-core::mcp`'s, re-exported here (R69). Until M03a–M03c land, `parse_mcp` and
//! `canonical_call` return `ParseError::NotImplemented`, which the gate denies (fail closed).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod canonical;
pub mod error;
pub mod grant;
pub mod http;
pub mod json;
pub mod jsonrpc;
pub mod limits;
mod model;
pub mod revision;
pub mod toolcall;

pub use canonical::canonical_call;
pub use error::ParseError;
pub use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
pub use grant::{call_hash, grant_hash};
pub use http::{HttpView, parse_mcp};
pub use json::JsonValue;
pub use jsonrpc::{JsonRpcId, JsonRpcItem, McpMessage};
pub use limits::ParseLimits;
pub use revision::{McpRevision, McpRevisionSel};
pub use toolcall::McpToolCall;

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
