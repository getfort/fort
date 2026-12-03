//! The predicate JSON path grammar, a subset of RFC 9535 (design/01 §2.4.7):
//!
//! ```text
//! path    = "$" 1*16segment
//! segment = "." name | "[" quoted "]" | "[" index "]" | "[*]"
//! name    = (ALPHA / "_") *(ALPHA / DIGIT / "_" / "-")
//! quoted  = DQUOTE *json-char DQUOTE / "'" *char "'"     ; JSON string escapes
//! index   = "0" / (%x31-39 *3DIGIT)                       ; 0..=1023
//! ```
//!
//! At most one `[*]` per path; bare `$` is refused. Errors are E0501.

use std::iter::Peekable;
use std::str::Chars;

use fort_core::policy_ir::{JsonPath, PathSegment};

/// At most this many segments.
pub(crate) const MAX_SEGMENTS: usize = 16;

/// Parses `text`, or says what is wrong with it.
pub(crate) fn parse(text: &str) -> Result<JsonPath, &'static str> {
    let mut it = text.chars().peekable();
    if it.next() != Some('$') {
        return Err("a path starts with `$`");
    }
    let mut segments = Vec::new();
    while let Some(c) = it.next() {
        let segment = match c {
            '.' => PathSegment::Key(name(&mut it)?),
            '[' => bracket(&mut it)?,
            _ => return Err("expected `.` or `[`"),
        };
        segments.push(segment);
    }
    if segments.is_empty() {
        return Err("a path needs at least one segment after `$`");
    }
    if segments.len() > MAX_SEGMENTS {
        return Err("a path has at most 16 segments");
    }
    if segments
        .iter()
        .filter(|s| **s == PathSegment::Wildcard)
        .count()
        > 1
    {
        return Err("a path has at most one `[*]`");
    }
    Ok(JsonPath {
        text: text.to_owned(),
        segments,
    })
}

/// `name` after a `.`.
fn name(it: &mut Peekable<Chars<'_>>) -> Result<String, &'static str> {
    let mut s = String::new();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => s.push(c),
        _ => return Err("a name starts with a letter or `_`"),
    }
    while let Some(&c) = it.peek() {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            break;
        }
        s.push(c);
        it.next();
    }
    Ok(s)
}

/// What follows a `[`: `*]`, an index or a quoted name.
fn bracket(it: &mut Peekable<Chars<'_>>) -> Result<PathSegment, &'static str> {
    let segment = match it.next() {
        Some('*') => PathSegment::Wildcard,
        Some(q @ ('"' | '\'')) => PathSegment::Key(quoted(it, q)?),
        Some(d @ '0'..='9') => PathSegment::Index(index(it, d)?),
        _ => return Err("expected `*`, an index or a quoted name after `[`"),
    };
    if it.next() == Some(']') {
        Ok(segment)
    } else {
        Err("expected `]`")
    }
}

/// `index`: `0` or a number without leading zero, at most 1023.
fn index(it: &mut Peekable<Chars<'_>>, first: char) -> Result<u16, &'static str> {
    let mut digits = String::from(first);
    while let Some(&c @ '0'..='9') = it.peek() {
        digits.push(c);
        it.next();
    }
    if digits.len() > 1 && first == '0' {
        return Err("an index has no leading zero");
    }
    match digits.parse::<u16>() {
        Ok(n) if n <= 1023 => Ok(n),
        _ => Err("an index is at most 1023"),
    }
}

/// A quoted name up to the closing `quote`, with JSON escapes (and `\'` inside `'…'`).
fn quoted(it: &mut Peekable<Chars<'_>>, quote: char) -> Result<String, &'static str> {
    let mut s = String::new();
    loop {
        match it.next() {
            None => return Err("unterminated quoted name"),
            Some(c) if c == quote => return Ok(s),
            Some('\\') => s.push(escape(it, quote)?),
            Some(c) if c < ' ' => return Err("control characters must be escaped"),
            Some(c) => s.push(c),
        }
    }
}

fn escape(it: &mut Peekable<Chars<'_>>, quote: char) -> Result<char, &'static str> {
    Ok(match it.next() {
        Some('b') => '\u{8}',
        Some('f') => '\u{c}',
        Some('n') => '\n',
        Some('r') => '\r',
        Some('t') => '\t',
        Some(c @ ('\\' | '/')) => c,
        Some(c) if c == quote => c,
        Some('u') => {
            let hi = hex4(it)?;
            if (0xD800..0xDC00).contains(&hi) {
                if it.next() != Some('\\') || it.next() != Some('u') {
                    return Err("a high surrogate needs a low surrogate");
                }
                let lo = hex4(it)?;
                if !(0xDC00..0xE000).contains(&lo) {
                    return Err("a high surrogate needs a low surrogate");
                }
                let c = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                char::from_u32(c).ok_or("invalid escape")?
            } else {
                char::from_u32(hi).ok_or("a lone low surrogate is not a character")?
            }
        }
        _ => return Err("invalid escape"),
    })
}

fn hex4(it: &mut Peekable<Chars<'_>>) -> Result<u32, &'static str> {
    let mut n = 0;
    for _ in 0..4 {
        let d = it
            .next()
            .and_then(|c| c.to_digit(16))
            .ok_or("`\\u` takes 4 hex digits")?;
        n = n * 16 + d;
    }
    Ok(n)
}
