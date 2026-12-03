//! The strict YAML dialect over `saphyr` (design/01 §2.2, POL-021).
//!
//! We read `saphyr-parser`'s event stream rather than a loaded tree: a loader resolves aliases
//! and merges duplicate keys before we could see them, and drops the spans diagnostics need.

use std::collections::BTreeMap;

use fort_core::policy_ir::RepoPath;
use saphyr_parser::{Event, Marker, Parser, ScalarStyle};

use crate::diag::{self, DiagCode, Diagnostic, RelatedSpan};
use crate::source::layout::MAX_FILE_BYTES;
use crate::yaml::spanned::{Pos, Span, Spanned, Value};

/// At most this many nested sequences and mappings (E0107).
pub const MAX_DEPTH: usize = 32;
/// At most this many bytes per scalar (E0106).
pub const MAX_SCALAR_BYTES: usize = 64 << 10;

/// Parses one normalised file into a spanned value, or every dialect violation found.
pub fn parse(file: &RepoPath, text: &str) -> Result<Spanned<Value>, Vec<Diagnostic>> {
    if text.len() > MAX_FILE_BYTES {
        let message = "file is larger than 256 KiB";
        return Err(vec![Diagnostic::file_error(
            DiagCode::E0106,
            Some(file.clone()),
            message,
        )]);
    }
    if let Some(line) = directive_line(text) {
        let at = Span {
            start: Pos { line, column: 1 },
            end: Pos { line, column: 2 },
        };
        return Err(vec![at.error(
            DiagCode::E0101,
            file,
            "YAML directives (`%YAML`, `%TAG`) are not accepted",
        )]);
    }
    let mut b = Builder {
        file,
        diags: Vec::new(),
        stack: Vec::new(),
        root: None,
        docs: 0,
    };
    for event in Parser::new_from_str(text) {
        let flow = match event {
            Ok((event, span)) => b.event(event, span_of(span.start, span.end)),
            Err(e) => {
                let at = span_of(*e.marker(), *e.marker());
                // The parser refuses an alias to an undefined anchor, and flow nesting past 255
                // levels, before we see the event.
                let d = if e.info().contains("unknown anchor") {
                    at.error(DiagCode::E0103, file, "aliases are not accepted")
                } else if e.info().contains("recursion limit") {
                    at.error(DiagCode::E0107, file, "nesting is deeper than 32 levels")
                } else {
                    at.error(DiagCode::E0101, file, format!("invalid YAML: {}", e.info()))
                };
                b.diags.push(d);
                Flow::Stop
            }
        };
        if flow == Flow::Stop {
            break;
        }
    }
    match b.root {
        Some(root) if b.diags.is_empty() => Ok(root),
        None if b.diags.is_empty() => {
            let message = "file has no YAML document";
            Err(vec![Diagnostic::file_error(
                DiagCode::E0101,
                Some(file.clone()),
                message,
            )])
        }
        _ => Err(diag::finish(b.diags)),
    }
}

/// The 1-based line of a `%` directive in the prologue (before any content or `---`).
fn directive_line(text: &str) -> Option<u32> {
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if line.starts_with('%') {
            return Some(u32::try_from(i + 1).unwrap_or(u32::MAX));
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return None;
        }
    }
    None
}

fn span_of(start: Marker, end: Marker) -> Span {
    let pos = |m: Marker| Pos {
        line: u32::try_from(m.line()).unwrap_or(u32::MAX),
        column: u32::try_from(m.col() + 1).unwrap_or(u32::MAX),
    };
    Span {
        start: pos(start),
        end: pos(end),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Go,
    Stop,
}

/// An open sequence or mapping.
enum Frame {
    Seq(Pos, Vec<Spanned<Value>>),
    Map {
        start: Pos,
        entries: Vec<(Spanned<String>, Spanned<Value>)>,
        key: Option<Spanned<String>>,
        seen: BTreeMap<String, Span>,
    },
}

struct Builder<'a> {
    file: &'a RepoPath,
    diags: Vec<Diagnostic>,
    stack: Vec<Frame>,
    root: Option<Spanned<Value>>,
    docs: usize,
}

impl Builder<'_> {
    fn error(&mut self, span: Span, code: DiagCode, message: impl Into<String>) {
        self.diags.push(span.error(code, self.file, message));
    }

    /// Refuses anchors (E0103) and tags (E0104) on a node.
    fn node_props(&mut self, span: Span, anchor: usize, tagged: bool) {
        if anchor != 0 {
            self.error(span, DiagCode::E0103, "anchors are not accepted");
        }
        if tagged {
            self.error(span, DiagCode::E0104, "tags are not accepted");
        }
    }

    fn event(&mut self, event: Event<'_>, span: Span) -> Flow {
        match event {
            Event::DocumentStart(_) => {
                self.docs += 1;
                if self.docs > 1 {
                    self.error(
                        span,
                        DiagCode::E0101,
                        "a file holds exactly one YAML document",
                    );
                    return Flow::Stop;
                }
            }
            Event::Alias(_) => {
                self.error(span, DiagCode::E0103, "aliases are not accepted");
                self.push(None, span);
            }
            Event::Scalar(text, style, anchor, tag) => {
                self.node_props(span, anchor, tag.is_some());
                let value = self.scalar(&text, style, span);
                self.push(value, span);
            }
            Event::SequenceStart(anchor, tag) => {
                return self.open(
                    span,
                    anchor,
                    tag.is_some(),
                    Frame::Seq(span.start, Vec::new()),
                );
            }
            Event::MappingStart(anchor, tag) => {
                let frame = Frame::Map {
                    start: span.start,
                    entries: Vec::new(),
                    key: None,
                    seen: BTreeMap::new(),
                };
                return self.open(span, anchor, tag.is_some(), frame);
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let (start, value) = match self.stack.pop() {
                    Some(Frame::Seq(start, items)) => (start, Value::Seq(items)),
                    Some(Frame::Map { start, entries, .. }) => (start, Value::Map(entries)),
                    None => return Flow::Stop,
                };
                let end = span.end;
                self.push(Some(value), Span { start, end });
            }
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => {}
        }
        Flow::Go
    }

    /// Sets the pending key of the open mapping, remembering `seen` spans for duplicates.
    fn set_key(&mut self, text: String, span: Span, seen_at: Option<Span>) {
        if let Some(Frame::Map { key, seen, .. }) = self.stack.last_mut() {
            if let Some(at) = seen_at {
                seen.entry(text.clone()).or_insert(at);
            }
            *key = Some(Spanned { value: text, span });
        }
    }

    fn open(&mut self, span: Span, anchor: usize, tagged: bool, frame: Frame) -> Flow {
        self.node_props(span, anchor, tagged);
        if self.stack.len() >= MAX_DEPTH {
            self.error(span, DiagCode::E0107, "nesting is deeper than 32 levels");
            return Flow::Stop;
        }
        self.stack.push(frame);
        Flow::Go
    }

    /// Resolves a scalar; `None` when it was refused (the diagnostic is already recorded).
    fn scalar(&mut self, text: &str, style: ScalarStyle, span: Span) -> Option<Value> {
        let is_key = matches!(self.stack.last(), Some(Frame::Map { key: None, .. }));
        if text.len() > MAX_SCALAR_BYTES {
            self.error(span, DiagCode::E0106, "scalar is larger than 64 KiB");
            return None;
        }
        if style != ScalarStyle::Plain {
            return Some(Value::String(text.to_owned()));
        }
        match resolve_plain(text) {
            Ok(value @ Value::String(_)) => Some(value),
            Ok(_) | Err(_) if is_key => {
                let message = "mapping keys are plain strings: quote this key";
                self.error(span, DiagCode::E0101, message);
                None
            }
            Ok(value) => Some(value),
            Err((code, message)) => {
                self.error(span, code, message);
                None
            }
        }
    }

    /// Adds a finished node to the open collection (as a key or a value) or as the root. A
    /// refused node (`None`) keeps its place so the structure stays aligned; the parse fails.
    fn push(&mut self, value: Option<Value>, span: Span) {
        let is_key = matches!(self.stack.last(), Some(Frame::Map { key: None, .. }));
        if is_key {
            return self.push_key(value, span);
        }
        let node = Spanned {
            value: value.unwrap_or(Value::Seq(Vec::new())),
            span,
        };
        match self.stack.last_mut() {
            None => self.root = Some(node),
            Some(Frame::Seq(_, items)) => items.push(node),
            Some(Frame::Map { entries, key, .. }) => {
                if let Some(key) = key.take() {
                    entries.push((key, node));
                }
            }
        }
    }

    fn push_key(&mut self, value: Option<Value>, span: Span) {
        let text = match value {
            Some(Value::String(s)) => s,
            Some(other) => {
                let message = format!("mapping keys are plain strings, not a {}", other.kind());
                self.error(span, DiagCode::E0101, message);
                return self.set_key(String::new(), span, None);
            }
            None => return self.set_key(String::new(), span, None),
        };
        if text == "<<" {
            self.error(span, DiagCode::E0103, "merge keys are not accepted");
        }
        let first = match self.stack.last() {
            Some(Frame::Map { seen, .. }) => seen.get(&text).copied(),
            _ => None,
        };
        self.set_key(text.clone(), span, Some(span));
        if let Some(first) = first {
            let mut d = span.error(
                DiagCode::E0102,
                self.file,
                format!("duplicate key `{text}`"),
            );
            d.related.push(RelatedSpan {
                file: self.file.clone(),
                line: first.start.line,
                column: first.start.column,
                message: "first defined here".to_owned(),
            });
            self.diags.push(d);
        }
    }
}

/// Resolves a plain scalar under the YAML 1.2 core schema, refusing what the dialect refuses.
fn resolve_plain(s: &str) -> Result<Value, (DiagCode, &'static str)> {
    let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
    match s {
        "" | "~" | "null" | "Null" | "NULL" => Err((
            DiagCode::E0203,
            "explicit null is not accepted: omit the key instead",
        )),
        "true" | "True" | "TRUE" => Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => Ok(Value::Bool(false)),
        _ if is_digits(unsigned) => {
            if unsigned.len() > 1 && unsigned.starts_with('0') {
                return Err((
                    DiagCode::E0204,
                    "integers with a leading zero are not accepted",
                ));
            }
            s.parse()
                .map(Value::Int)
                .map_err(|_| (DiagCode::E0205, "integer is out of range"))
        }
        _ if is_radix(s, "0x", |c| c.is_ascii_hexdigit())
            || is_radix(s, "0o", |c| matches!(c, '0'..='7')) =>
        {
            Err((
                DiagCode::E0204,
                "hex and octal integers are not accepted: write a decimal",
            ))
        }
        _ if matches!(unsigned, ".inf" | ".Inf" | ".INF")
            || matches!(s, ".nan" | ".NaN" | ".NAN") =>
        {
            Err((DiagCode::E0204, "`.inf` and `.nan` are not accepted"))
        }
        _ if is_float(unsigned)
            && unsigned.starts_with('0')
            && unsigned.as_bytes().get(1).is_some_and(u8::is_ascii_digit) =>
        {
            Err((
                DiagCode::E0204,
                "numbers with a leading zero are not accepted",
            ))
        }
        _ if is_float(unsigned) => match s.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(Value::Float(f)),
            _ => Err((DiagCode::E0205, "number is out of range")),
        },
        _ => Ok(Value::String(s.to_owned())),
    }
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_radix(s: &str, prefix: &str, digit: fn(char) -> bool) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|d| !d.is_empty() && d.chars().all(digit))
}

/// `( \. [0-9]+ | [0-9]+ ( \. [0-9]* )? ) ( [eE] [-+]? [0-9]+ )?` without the sign.
fn is_float(s: &str) -> bool {
    let (mantissa, exponent) = match s.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e.strip_prefix(['-', '+']).unwrap_or(e))),
        None => (s, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some(("", frac)) => is_digits(frac),
        Some((int, frac)) => is_digits(int) && (frac.is_empty() || is_digits(frac)),
        None => is_digits(mantissa),
    };
    mantissa_ok && exponent.is_none_or(is_digits)
}

#[cfg(test)]
#[path = "parse_tests.rs"]
mod tests;
