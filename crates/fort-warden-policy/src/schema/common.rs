//! What every schema document shares (design/01 §2.4): the per-file context, mapping fields
//! with reserved and unknown key checks (E0701/E0702, then E0201), and typed accessors that
//! report wrong types (E0203), bad formats (E0204) and out-of-range values (E0205).

use std::cell::OnceCell;

use fort_core::InvalidValue;
use fort_core::policy_ir::RepoPath;

use super::reserved::{self, Place};
use crate::diag::{DiagCode, Diagnostic, Severity};
use crate::yaml::{Span, Spanned, Value};

/// The entries of a YAML mapping, in source order.
pub(crate) type Entries = [(Spanned<String>, Spanned<Value>)];

/// The document kinds of `schema_version` 1; the directory decides which one a file must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DocKind {
    /// `fort.yaml`.
    Bundle,
    /// `projects/<p>/project.yaml`.
    Project,
    /// `projects/<p>/agents/<a>.yaml`.
    Agent,
    /// `projects/<p>/tool-servers/<s>.yaml`.
    ToolServer,
    /// `projects/<p>/rulesets/<r>.yaml`.
    Ruleset,
}

impl DocKind {
    /// The `kind:` value.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "Bundle",
            Self::Project => "Project",
            Self::Agent => "Agent",
            Self::ToolServer => "ToolServer",
            Self::Ruleset => "Ruleset",
        }
    }
}

/// Shaping state for one file: where it is, what it must be, and what was found.
pub(crate) struct Ctx<'a> {
    /// The file.
    pub(crate) file: &'a RepoPath,
    /// The kind its directory requires.
    pub(crate) kind: DocKind,
    /// The file's normalised text, for literals the parsed value cannot carry exactly.
    source: &'a str,
    /// Where each character and line starts in `source`, built on the first [`Ctx::literal`].
    index: OnceCell<SourceIndex>,
    /// Errors and warnings, in the order found.
    pub(crate) diags: Vec<Diagnostic>,
}

/// Character and line offsets of one file, so a (line, column) span maps to bytes in O(1).
struct SourceIndex {
    /// The byte offset of every character (files are at most 256 KiB, so `u32` fits).
    char_bytes: Vec<u32>,
    /// The character index where each line starts.
    line_chars: Vec<usize>,
}

impl SourceIndex {
    fn new(source: &str) -> Self {
        let mut char_bytes = Vec::with_capacity(source.len());
        let mut line_chars = vec![0];
        for (i, (byte, c)) in source.char_indices().enumerate() {
            char_bytes.push(u32::try_from(byte).unwrap_or(u32::MAX));
            if c == '\n' {
                line_chars.push(i + 1);
            }
        }
        Self {
            char_bytes,
            line_chars,
        }
    }
}

/// A schema mapping whose keys have been checked.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'v> {
    /// The mapping's span (where a missing field is reported).
    pub(crate) span: Span,
    entries: &'v Entries,
}

impl<'v> Fields<'v> {
    /// The value of a known key, if present.
    pub(crate) fn get(&self, key: &str) -> Option<&'v Spanned<Value>> {
        self.entries
            .iter()
            .find(|(k, _)| k.value == key)
            .map(|(_, v)| v)
    }

    /// The value of a required key; E0202 when it is missing.
    pub(crate) fn req(&self, cx: &mut Ctx<'_>, key: &str) -> Option<&'v Spanned<Value>> {
        let v = self.get(key);
        if v.is_none() {
            let message = format!("missing required field `{key}`");
            cx.error(self.span, DiagCode::E0202, message);
        }
        v
    }

    /// True when the key is present.
    pub(crate) fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
}

impl<'a> Ctx<'a> {
    /// A context for `file`, which must hold a `kind` document.
    pub(crate) fn new(file: &'a RepoPath, kind: DocKind, source: &'a str) -> Self {
        Self {
            file,
            kind,
            source,
            index: OnceCell::new(),
            diags: Vec::new(),
        }
    }

    /// The source text of a one-line node, e.g. a number as written; `None` otherwise.
    ///
    /// Constant time after one linear pass over the file, so a document full of decimal
    /// operands, even on one long flow line, shapes in linear time.
    pub(crate) fn literal(&self, span: Span) -> Option<String> {
        if span.start.line != span.end.line {
            return None;
        }
        let index = self.index.get_or_init(|| SourceIndex::new(self.source));
        let line = usize::try_from(span.start.line).ok()?.checked_sub(1)?;
        let first = *index.line_chars.get(line)?;
        let start = first.checked_add(usize::try_from(span.start.column).ok()?.checked_sub(1)?)?;
        let len = usize::try_from(span.end.column.checked_sub(span.start.column)?).ok()?;
        let byte = |char_index: usize| match index.char_bytes.get(char_index) {
            Some(&b) => usize::try_from(b).ok(),
            None => (char_index == index.char_bytes.len()).then_some(self.source.len()),
        };
        let text = self
            .source
            .get(byte(start)?..byte(start.checked_add(len)?)?)?;
        // A span on one line never covers a line break.
        (!text.contains('\n')).then(|| text.to_owned())
    }

    /// True once an error has been recorded.
    pub(crate) fn failed(&self) -> bool {
        self.diags.iter().any(|d| d.severity == Severity::Error)
    }

    /// Records an error at `span`.
    pub(crate) fn error(&mut self, span: Span, code: DiagCode, message: impl Into<String>) {
        self.diags.push(span.error(code, self.file, message));
    }

    /// Records an error that enforces `contract`.
    pub(crate) fn error_for(
        &mut self,
        span: Span,
        code: DiagCode,
        contract: &'static str,
        message: impl Into<String>,
    ) {
        let mut d = span.error(code, self.file, message);
        d.contract = Some(contract);
        self.diags.push(d);
    }

    /// Records a warning at `span`.
    pub(crate) fn warn(&mut self, span: Span, code: DiagCode, message: impl Into<String>) {
        let mut d = span.error(code, self.file, message);
        d.severity = Severity::Warning;
        self.diags.push(d);
    }

    /// Checks a schema mapping: reserved keys first (E0701/E0702), then keys not in `known`
    /// (E0201, POL-002). `None` (E0203) when `v` is not a mapping.
    pub(crate) fn fields<'v>(
        &mut self,
        v: &'v Spanned<Value>,
        key: &str,
        place: Place,
        known: &[&str],
    ) -> Option<Fields<'v>> {
        let Value::Map(entries) = &v.value else {
            self.wrong_type(v, key, "a mapping");
            return None;
        };
        for (k, _) in entries {
            if let Some(r) = reserved::check(&k.value, self.kind, place) {
                self.error_for(k.span, r.code, r.contract, r.message(&k.value));
            } else if !known.contains(&k.value.as_str()) {
                let message = format!("unknown field `{}`", shown(&k.value));
                self.error_for(k.span, DiagCode::E0201, "POL-002", message);
            }
        }
        Some(Fields {
            span: v.span,
            entries,
        })
    }

    /// The entries of a free-form map (`env`, `labels`), whose keys are data.
    pub(crate) fn map<'v>(&mut self, v: &'v Spanned<Value>, key: &str) -> Option<&'v Entries> {
        let Value::Map(entries) = &v.value else {
            self.wrong_type(v, key, "a mapping");
            return None;
        };
        Some(entries)
    }

    /// E0203: `key` holds the wrong kind of value.
    pub(crate) fn wrong_type(&mut self, v: &Spanned<Value>, key: &str, want: &str) {
        let what = if key.is_empty() {
            "the document".to_owned()
        } else {
            format!("`{key}`")
        };
        let kind = v.value.kind();
        let article = if kind.starts_with('i') { "an" } else { "a" };
        let message = format!("{what} must be {want}, not {article} {kind}");
        self.error(v.span, DiagCode::E0203, message);
    }

    /// A string.
    pub(crate) fn string<'v>(&mut self, v: &'v Spanned<Value>, key: &str) -> Option<&'v str> {
        let Value::String(s) = &v.value else {
            self.wrong_type(v, key, "a string");
            return None;
        };
        Some(s)
    }

    /// A boolean.
    pub(crate) fn boolean(&mut self, v: &Spanned<Value>, key: &str) -> Option<bool> {
        let Value::Bool(b) = v.value else {
            self.wrong_type(v, key, "true or false");
            return None;
        };
        Some(b)
    }

    /// An integer in `lo..=hi` (E0205 outside).
    pub(crate) fn int_in(
        &mut self,
        v: &Spanned<Value>,
        key: &str,
        lo: i64,
        hi: i64,
    ) -> Option<i64> {
        let Value::Int(n) = v.value else {
            self.wrong_type(v, key, "an integer");
            return None;
        };
        if (lo..=hi).contains(&n) {
            Some(n)
        } else {
            let message = format!("`{key}` must be between {lo} and {hi}");
            self.error(v.span, DiagCode::E0205, message);
            None
        }
    }

    /// A list of `min..=max` items. An empty list where one item is required is a missing
    /// field (E0202, T-POL-003-a); a longer one is out of range (E0205).
    pub(crate) fn seq<'v>(
        &mut self,
        v: &'v Spanned<Value>,
        key: &str,
        min: usize,
        max: usize,
    ) -> Option<&'v [Spanned<Value>]> {
        let Value::Seq(items) = &v.value else {
            self.wrong_type(v, key, "a list");
            return None;
        };
        if items.len() < min {
            let message = if min == 1 {
                format!("`{key}` must not be empty")
            } else {
                format!("`{key}` must list at least {min} items")
            };
            self.error(v.span, DiagCode::E0202, message);
            return None;
        }
        if items.len() > max {
            let message = format!("`{key}` lists more than {max} items");
            self.error(v.span, DiagCode::E0205, message);
            return None;
        }
        Some(items)
    }

    /// A string of at most `max_chars` characters (E0205).
    pub(crate) fn text(
        &mut self,
        v: &Spanned<Value>,
        key: &str,
        max_chars: usize,
    ) -> Option<String> {
        let s = self.string(v, key)?;
        if s.chars().count() > max_chars {
            let message = format!("`{key}` is longer than {max_chars} characters");
            self.error(v.span, DiagCode::E0205, message);
            return None;
        }
        Some(s.to_owned())
    }

    /// A string turned into a validated type by `make`; E0204 with its rule when it fails.
    pub(crate) fn newtype<T>(
        &mut self,
        v: &Spanned<Value>,
        key: &str,
        make: impl FnOnce(String) -> Result<T, InvalidValue>,
    ) -> Option<Spanned<T>> {
        let s = self.string(v, key)?;
        match make(s.to_owned()) {
            Ok(value) => Some(Spanned {
                value,
                span: v.span,
            }),
            Err(e) => {
                let message = format!("invalid `{key}`: {}", e.why);
                self.error(v.span, DiagCode::E0204, message);
                None
            }
        }
    }

    /// One of a fixed set of strings (E0204 otherwise).
    pub(crate) fn one_of<T: Copy>(
        &mut self,
        v: &Spanned<Value>,
        key: &str,
        options: &[(&str, T)],
    ) -> Option<T> {
        let s = self.string(v, key)?;
        if let Some((_, t)) = options.iter().find(|(name, _)| *name == s) {
            return Some(*t);
        }
        let names: Vec<&str> = options.iter().map(|(name, _)| *name).collect();
        let message = format!("`{key}` must be one of: {}", names.join(", "));
        self.error(v.span, DiagCode::E0204, message);
        None
    }

    /// E0208 for each item whose `name` repeats an earlier one.
    pub(crate) fn unique<'n>(
        &mut self,
        what: &str,
        items: impl IntoIterator<Item = (&'n str, Span)>,
    ) {
        let mut seen = std::collections::BTreeSet::new();
        for (name, span) in items {
            if !seen.insert(name) {
                self.error(span, DiagCode::E0208, format!("duplicate {what} `{name}`"));
            }
        }
    }
}

/// An error was recorded in the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failed;

/// An optional field: `Ok(None)` when absent or defaulted away, `Err` when it was invalid.
pub(crate) type Opt<T> = Result<Option<T>, Failed>;

/// An optional field through `parse`.
pub(crate) fn optional<T>(
    v: Option<&Spanned<Value>>,
    parse: impl FnOnce(&Spanned<Value>) -> Option<T>,
) -> Opt<T> {
    match v {
        None => Ok(None),
        Some(v) => parse(v).map(Some).ok_or(Failed),
    }
}

/// Every item of a list through `item`; `None` if the list or any item failed.
pub(crate) fn all<T>(
    items: Option<&[Spanned<Value>]>,
    mut item: impl FnMut(&Spanned<Value>) -> Option<T>,
) -> Option<Vec<T>> {
    let items = items?;
    // Every item runs, so each one reports its own errors.
    let out: Vec<Option<T>> = items.iter().map(&mut item).collect();
    out.into_iter().collect()
}

/// `^[a-z0-9][a-z0-9-]{0,62}$`: design/01 `name` and `rule_id`.
pub(crate) fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=63).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A key as written, for a message: control characters escaped and at most 64 characters, so
/// a hostile key cannot reach a terminal or UI raw.
pub(crate) fn shown(key: &str) -> String {
    let mut out: String = key.chars().take(64).flat_map(char::escape_debug).collect();
    if key.chars().count() > 64 {
        out.push('…');
    }
    out
}

/// A character that must not appear in one-line text shown to people: controls, line and
/// paragraph separators, and invisible format characters (bidi overrides, zero-width), which
/// could make text read differently from what it is.
pub(crate) fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}
