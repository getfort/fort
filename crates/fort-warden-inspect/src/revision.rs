//! `MCP-Protocol-Version` selection (design/02 §5.3), mirroring OpenShell v0.1.5's
//! `select_request_protocol_version` so the gate and OpenShell never pick different revisions.

use crate::error::ParseError;
use crate::http::header_values;
use crate::jsonrpc::{Classified, JsonRpcItem, McpMessage, MetaVersion, Payload};

const HEADER: &str = "mcp-protocol-version";

/// The MCP revisions the gate accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum McpRevision {
    /// 2025-03-26 (the only one with batches).
    V2025_03_26,
    /// 2025-06-18.
    V2025_06_18,
    /// 2025-11-25.
    V2025_11_25,
    /// 2026-07-28.
    V2026_07_28,
}

/// The revision of a single message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum McpRevisionSel {
    /// An `initialize` request, before a revision is negotiated.
    Initialization,
    /// Selected from the header.
    Selected(McpRevision),
}

impl McpRevision {
    /// The header value naming this revision.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::V2025_03_26 => "2025-03-26",
            Self::V2025_06_18 => "2025-06-18",
            Self::V2025_11_25 => "2025-11-25",
            Self::V2026_07_28 => "2026-07-28",
        }
    }

    /// An exact header value.
    fn parse(value: &str) -> Option<Self> {
        [
            Self::V2025_03_26,
            Self::V2025_06_18,
            Self::V2025_11_25,
            Self::V2026_07_28,
        ]
        .into_iter()
        .find(|r| r.as_str() == value)
    }
}

/// The revision the headers select: none → 2025-03-26; one exact value → that revision, another
/// → `UnsupportedVersion`; two values, an empty one, a list, or a header the `connection` header
/// names (forwarding would drop it) → `VersionHeader`.
pub(crate) fn from_headers(headers: &[(String, String)]) -> Result<McpRevision, ParseError> {
    let nominated = header_values(headers, "connection")
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(HEADER));
    if nominated {
        return Err(ParseError::VersionHeader);
    }
    let mut values = header_values(headers, HEADER);
    let Some(value) = values.next() else {
        return Ok(McpRevision::V2025_03_26);
    };
    if value.is_empty() || value.contains(',') || values.next().is_some() {
        return Err(ParseError::VersionHeader);
    }
    McpRevision::parse(value).ok_or_else(|| ParseError::UnsupportedVersion(value.to_owned()))
}

/// The message a classified POST body is under its revision (design/02 §5.3 rules table).
pub(crate) fn select(
    headers: &[(String, String)],
    classified: Classified,
) -> Result<McpMessage, ParseError> {
    let revision = from_headers(headers)?;
    let Classified {
        payload,
        meta_versions,
    } = classified;
    match payload {
        Payload::Batch(items) => {
            if revision != McpRevision::V2025_03_26 {
                return Err(ParseError::BatchNotAllowed);
            }
            if items.iter().any(|i| i.method() == Some("initialize")) {
                return Err(ParseError::InitializeInBatch);
            }
            check_meta(&meta_versions, revision)?;
            Ok(McpMessage::Batch { revision, items })
        }
        Payload::Single(item) => {
            let modern_meta = matches!(
                meta_versions.first(),
                Some(Some(MetaVersion::Str(v))) if v == McpRevision::V2026_07_28.as_str()
            );
            let initialize =
                matches!(&item, JsonRpcItem::Request { method, .. } if method == "initialize");
            // Legacy initialization negotiates its revision in the body; a sessionless
            // (2026-07-28) request never takes that exemption.
            if initialize && revision != McpRevision::V2026_07_28 && !modern_meta {
                return Ok(McpMessage::Single {
                    revision: McpRevisionSel::Initialization,
                    item,
                });
            }
            check_meta(&meta_versions, revision)?;
            Ok(McpMessage::Single {
                revision: McpRevisionSel::Selected(revision),
                item,
            })
        }
    }
}

/// Every `_meta` protocol version present equals the selected revision.
fn check_meta(metas: &[Option<MetaVersion>], revision: McpRevision) -> Result<(), ParseError> {
    for meta in metas.iter().flatten() {
        match meta {
            MetaVersion::Str(v) if v == revision.as_str() => {}
            MetaVersion::Str(v) => return Err(ParseError::UnsupportedVersion(v.clone())),
            MetaVersion::NotAString => return Err(ParseError::UnsupportedVersion(String::new())),
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "revision_tests.rs"]
mod tests;
