//! Size caps (design/09 §3.2, §5; OPM-009) and the path-under-roots check for local files
//! (OPM-008). Page sizes and list fitting belong to the tools (M11b); every result still passes
//! the server's size backstop.

use std::path::{Path, PathBuf};

use fort_config::cli::McpLimits;

use crate::errors::ToolError;
use crate::quote::InlineCap;

/// The configured caps, in bytes. `[mcp.limits]` ranges are checked by `Settings::from_config`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) untrusted_value: usize,
    pub(crate) raw_entry: usize,
    pub(crate) result: usize,
}

impl From<&McpLimits> for Limits {
    fn from(l: &McpLimits) -> Self {
        // A value that does not fit `usize` becomes 0: everything is cut (fail closed).
        let n = |v: u32| usize::try_from(v).unwrap_or(0);
        Self {
            untrusted_value: n(l.untrusted_value_bytes),
            raw_entry: n(l.raw_entry_bytes),
            result: n(l.result_bytes),
        }
    }
}

/// A tool name written by an agent.
pub(crate) const TOOL_NAME_CAP: usize = 256;
/// The tool name in an elicitation message.
pub(crate) const ELICIT_TOOL: InlineCap = InlineCap {
    max_chars: 64,
    max_bytes: 256,
};
/// The arguments in an elicitation message (design/09 §3.1: 1 KiB).
pub(crate) const ELICIT_ARGS: InlineCap = InlineCap {
    max_chars: 1_024,
    max_bytes: 1_024,
};
/// `render_message` (design/09 §3.3), in characters.
pub(crate) const RENDER_MESSAGE_MAX: usize = 1_500;
/// `verify_ledger` findings and `policy_diff` diagnostics.
pub(crate) const FINDINGS_MAX: usize = 100;
/// See [`FINDINGS_MAX`].
pub(crate) const DIAGNOSTICS_MAX: usize = 100;
/// Streams `verify_ledger` checks without a `stream_id`.
pub(crate) const VERIFY_STREAMS_MAX: usize = 50;
/// `get_agent`'s `recent_decisions`.
pub(crate) const RECENT_DECISIONS_MAX: usize = 50;
/// `explain_agent`'s text (M16a).
pub(crate) const EXPLAIN_TEXT_MAX: usize = 65_536;
/// Files the bundle packer reads for `policy_diff`.
pub(crate) const PACK_MAX_FILES: usize = 2_000;
/// Bytes the bundle packer reads for `policy_diff`.
pub(crate) const PACK_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// The longest path accepted.
const PATH_MAX: usize = 4_096;

/// `input` (relative to `base`, the working directory at launch) canonicalised with symlinks
/// resolved, when that lies under one of `roots` (already canonical); else `path_not_allowed`.
/// A missing path is refused the same way, so it cannot probe outside the roots.
pub(crate) fn resolve_under_roots(
    input: &str,
    roots: &[PathBuf],
    base: &Path,
) -> Result<PathBuf, ToolError> {
    if input.is_empty() || input.len() > PATH_MAX || input.contains('\0') {
        return Err(ToolError::path_not_allowed());
    }
    let joined = base.join(input);
    let canonical = std::fs::canonicalize(joined).map_err(|_| ToolError::path_not_allowed())?;
    if roots.iter().any(|r| canonical.starts_with(r)) {
        Ok(canonical)
    } else {
        Err(ToolError::path_not_allowed())
    }
}
