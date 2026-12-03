//! Content normalisation: UTF-8, BOM, line endings (design/01 §2.3 step 2).

/// Normalises one included file: valid UTF-8 (else `None`, E0105), one leading U+FEFF removed
/// (a second one is refused, `None`, so normalising canonical content never changes it),
/// CRLF and then lone CR turned into LF, and a final LF added to non-empty content that lacks
/// one. Nothing else changes: trailing spaces, tabs and comments are kept.
pub(crate) fn normalize(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.starts_with('\u{feff}') {
        return None;
    }
    let mut out = String::with_capacity(text.len() + 1);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

#[cfg(test)]
#[path = "normalize_tests.rs"]
mod tests;
