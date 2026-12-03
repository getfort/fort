//! Quoting of agent-written and runtime-reported text (design/09 §3.1; OPM-004, OPM-009).
//!
//! Such text appears only as an [`Untrusted`] JSON string under an `untrusted` object, or, in an
//! elicitation message, through [`inline`]. Characters that can hide or reorder text (C0 other
//! than tab and newline, DEL, C1, bidi controls, zero-width characters) are escaped (owner
//! decision O3). Values are cut one rendered piece at a time, so a cut never splits an escape
//! or a multi-byte character; `bytes` and `sha256` describe the full raw value.

use std::fmt::Write as _;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Who produced an untrusted value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum UntrustedSource {
    /// An AI agent.
    Agent,
    /// The runtime, on an agent's behalf.
    Runtime,
}

/// One quoted value (design/09 §2.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[allow(clippy::struct_field_names)] // `untrusted` is the wire name (design/09 §2.3)
pub(crate) struct Untrusted {
    pub(crate) untrusted: bool,
    pub(crate) source: UntrustedSource,
    pub(crate) value: String,
    pub(crate) bytes: u32,
    pub(crate) truncated: bool,
    pub(crate) sha256: String,
}

/// The `untrusted` object of design/09 §2.5; absent fields are omitted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct UntrustedFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tool: Option<Untrusted>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) arguments: Option<Untrusted>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ocsf_summary: Option<Untrusted>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw: Option<Untrusted>,
}

/// The limits of an [`inline`] quote, both counted on the rendered text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InlineCap {
    pub(crate) max_chars: usize,
    pub(crate) max_bytes: usize,
}

/// `full` as an [`Untrusted`] value of at most `cap` bytes.
pub(crate) fn quote(source: UntrustedSource, full: &str, cap: usize) -> Untrusted {
    quote_rendered(source, full, false, cap)
}

/// [`quote`] for a value fortd already rendered and may have cut (`Approval.arguments_json`,
/// R87).
pub(crate) fn quote_rendered(
    source: UntrustedSource,
    full: &str,
    server_truncated: bool,
    cap: usize,
) -> Untrusted {
    let (value, cut) = render(full, usize::MAX, cap, false);
    let sha256 =
        Sha256::digest(full.as_bytes())
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
    Untrusted {
        untrusted: true,
        source,
        value,
        bytes: u32::try_from(full.len()).unwrap_or(u32::MAX),
        truncated: cut || server_truncated,
        sha256,
    }
}

/// `full` as a JSON string literal for an elicitation message, and whether it was cut.
pub(crate) fn inline(full: &str, cap: InlineCap) -> (String, bool) {
    let (body, cut) = render(full, cap.max_chars, cap.max_bytes, true);
    (format!("\"{body}\""), cut)
}

/// Builds the rendered text one source character at a time; a piece that does not fit whole
/// ends it.
fn render(full: &str, max_chars: usize, max_bytes: usize, json: bool) -> (String, bool) {
    let mut out = String::new();
    let mut chars = 0usize;
    let mut piece = String::new();
    for c in full.chars() {
        piece.clear();
        push_piece(&mut piece, c, json);
        let n = piece.chars().count();
        if out.len().saturating_add(piece.len()) > max_bytes || chars.saturating_add(n) > max_chars
        {
            return (out, true);
        }
        out.push_str(&piece);
        chars += n;
    }
    (out, false)
}

fn push_piece(piece: &mut String, c: char, json: bool) {
    let hidden = hidden(c);
    if json {
        match c {
            '"' => piece.push_str("\\\""),
            '\\' => piece.push_str("\\\\"),
            '\n' => piece.push_str("\\n"),
            '\t' => piece.push_str("\\t"),
            _ if hidden => {
                let _ = write!(piece, "\\u{:04x}", u32::from(c));
            }
            _ => piece.push(c),
        }
    } else if hidden {
        let _ = write!(piece, "\\u{{{:04X}}}", u32::from(c));
    } else {
        piece.push(c);
    }
}

/// Characters that can hide or reorder text.
fn hidden(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00..=0x08
            | 0x0B..=0x1F
            | 0x7F..=0x9F
            | 0x061C
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060
            | 0x2066..=0x2069
            | 0xFEFF
    )
}
