//! `ParseLimits` (design/02 §2.5; values from `[gate.limits]`, §9).

/// The parser's limits. `Default` is design/02 §9's defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum body size.
    pub max_body_bytes: usize,
    /// Maximum array/object nesting; the root is depth 1.
    pub max_depth: u16,
    /// Maximum items in a batch.
    pub max_batch: usize,
    /// Maximum string length.
    pub max_string_bytes: usize,
    /// Maximum total values in one body.
    pub max_members: usize,
    /// Maximum JSON-RPC method length.
    pub max_method_len: usize,
    /// Maximum tool name length.
    pub max_tool_name_len: usize,
    /// Maximum string id length.
    pub max_id_len: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1_048_576,
            max_depth: 64,
            max_batch: 64,
            max_string_bytes: 1_048_576,
            max_members: 100_000,
            max_method_len: 128,
            max_tool_name_len: 128,
            max_id_len: 256,
        }
    }
}
