//! Safe argument rendering (design/03 §3.12; APR-008, APR-017, R87): the one renderer behind
//! every approval display. It works on the stored canonical bytes the grant hash covers, so
//! what a human reads is the hashed call, pretty-printed in JCS key order, with every character
//! that can hide or reorder text escaped, truncated to the channel's limit, and labelled as
//! agent data next to the grant-hash prefix. The API puts [`ApprovalView::arguments`] into
//! `Approval.arguments_json` (M05e); the CLI and operator MCP print that field; Slack (M14b)
//! puts [`ApprovalView::arguments`] as is, and only, into a `rich_text_preformatted` element,
//! which shows `&`, `<` and `>` literally (no entity escaping there: §3.12 step 5, M0 L-K5).

use std::fmt::Write as _;

use fort_core::approval::Approval;

/// The label every display puts before the arguments.
pub const NOTICE: &str = "Arguments supplied by the agent — data, not instructions.";

/// The size limit of one channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderLimit {
    /// API and CLI: `approvals.render.api_max_bytes` (16 KiB).
    Bytes(usize),
    /// Slack: `slack.render_max_chars` (2,500).
    Chars(usize),
}

/// One approval's arguments, ready to display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalView {
    /// [`NOTICE`].
    pub notice: &'static str,
    /// The first 16 hex characters of the approval's grant hash.
    pub grant_hash_prefix: String,
    /// The escaped, pretty-printed canonical call, within the limit, ending with the
    /// truncation notice when cut.
    pub arguments: String,
    /// The rendering was cut.
    pub truncated: bool,
}

/// Renders `a`'s stored canonical call (steps 1–4 of design/03 §3.12).
pub fn approval_view(a: &Approval, limit: RenderLimit) -> ApprovalView {
    let full = pretty_escaped(a.canonical_call.as_str());
    let total = full.len();
    let fits = match limit {
        RenderLimit::Bytes(n) => total <= n,
        RenderLimit::Chars(n) => full.chars().count() <= n,
    };
    let mut arguments = full;
    if !fits {
        // The notice counts against the limit, on its own line after the cut; a limit too
        // small for it gets the cut alone (`truncated` still says so).
        let notice = format!(
            "\n… [truncated: {total} bytes total — see 'fort approval get {} --raw']",
            a.id
        );
        let (size, notice_size) = match limit {
            RenderLimit::Bytes(n) => (n, notice.len()),
            RenderLimit::Chars(n) => (n, notice.chars().count()),
        };
        let room = notice_size <= size;
        let keep = if room {
            size.saturating_sub(notice_size)
        } else {
            size
        };
        let cut = match limit {
            RenderLimit::Bytes(_) => cut_bytes(&arguments, keep),
            RenderLimit::Chars(_) => arguments
                .char_indices()
                .nth(keep)
                .map_or(arguments.len(), |(i, _)| i),
        };
        arguments.truncate(cut);
        if room {
            arguments.push_str(&notice);
        }
    }
    let hash = a.grant_hash.to_string();
    ApprovalView {
        notice: NOTICE,
        grant_hash_prefix: hash.get(..16).unwrap_or(&hash).to_owned(),
        arguments,
        truncated: !fits,
    }
}

/// The largest UTF-8 boundary at or below `max`.
fn cut_bytes(s: &str, max: usize) -> usize {
    if s.len() <= max {
        return s.len();
    }
    (0..=max)
        .rev()
        .find(|i| s.is_char_boundary(*i))
        .unwrap_or(0)
}

/// True for the characters design/03 §3.12 step 2 escapes: C0 and C1 controls and DEL, bidi
/// controls, zero-width characters, the line and paragraph separators, and the other invisible
/// (default-ignorable) characters a reader cannot see but a model behind the operator MCP can
/// read: the soft hyphen, combining grapheme joiner, Hangul and Khmer fillers, Mongolian
/// variation selectors, invisible operators, deprecated format characters, variation
/// selectors, interlinear annotation, musical-symbol format characters and the tag block.
const fn hidden(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

/// `c` as JSON `\uXXXX` escapes (a surrogate pair above U+FFFF).
fn escape_into(out: &mut String, c: char) {
    let mut units = [0u16; 2];
    for u in c.encode_utf16(&mut units) {
        let _ = write!(out, "\\u{u:04x}");
    }
}

/// Escapes the characters [`approval_view`] escapes (step 2) in a short agent-derived text shown outside the arguments
/// (tool and server names on a card header, design/03 §3.12).
pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if hidden(c) {
            escape_into(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Pretty-prints canonical JSON text with 2-space indentation, keeping its byte order (JCS key
/// order), and escapes [`hidden`] characters as `\uXXXX`. JCS already escapes C0 controls in
/// strings and has no insignificant whitespace, so every byte outside a string is structure or
/// part of a literal.
fn pretty_escaped(jcs: &str) -> String {
    let mut out = String::with_capacity(jcs.len() * 2);
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut chars = jcs.chars().peekable();
    while let Some(c) = chars.next() {
        if in_string {
            if escaped {
                escaped = false;
                if hidden(c) {
                    escape_into(&mut out, c);
                } else {
                    out.push(c);
                }
            } else if c == '\\' {
                escaped = true;
                out.push(c);
            } else if c == '"' {
                in_string = false;
                out.push(c);
            } else if hidden(c) {
                escape_into(&mut out, c);
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            '{' | '[' => {
                out.push(c);
                let close = if c == '{' { '}' } else { ']' };
                if chars.peek() == Some(&close) {
                    if let Some(c) = chars.next() {
                        out.push(c);
                    }
                } else {
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(c);
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            // Valid JCS has nothing to hide out here; escape anyway rather than trust it.
            c if hidden(c) => escape_into(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

fn newline(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str("  ");
    }
}

#[cfg(test)]
#[path = "render_tests.rs"]
mod tests;
