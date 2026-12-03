//! `Spanned<Value>`: parsed YAML with source spans (design/01 §2.2).

use fort_core::policy_ir::RepoPath;

use crate::diag::{DiagCode, Diagnostic};

/// A position over normalised content: 1-based line, 1-based column in Unicode scalar values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pos {
    /// 1-based line.
    pub line: u32,
    /// 1-based column, in Unicode scalar values.
    pub column: u32,
}

/// A range of source text: `start` inclusive, `end` exclusive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Span {
    /// First character.
    pub start: Pos,
    /// Just past the last character.
    pub end: Pos,
}

impl Span {
    /// An error diagnostic at this span of `file`.
    pub fn error(self, code: DiagCode, file: &RepoPath, message: impl Into<String>) -> Diagnostic {
        Diagnostic::at(
            code,
            file,
            (self.start.line, self.start.column),
            (self.end.line, self.end.column),
            message,
        )
    }
}

/// A value with the span it was parsed from.
#[derive(Clone, Debug, PartialEq)]
pub struct Spanned<T> {
    /// The value.
    pub value: T,
    /// Where it is in the file.
    pub span: Span,
}

/// A YAML value under the strict dialect: YAML 1.2 core schema with no null (an explicit null
/// is an error, E0203), no tags, anchors or aliases, and string keys only.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// A quoted or block scalar, or a plain scalar that is not a bool or number.
    String(String),
    /// `true` or `false` (also `True`, `TRUE`, …).
    Bool(bool),
    /// A decimal integer that fits `i64`.
    Int(i64),
    /// A finite decimal float.
    Float(f64),
    /// A sequence.
    Seq(Vec<Spanned<Value>>),
    /// A mapping in source order; keys are unique.
    Map(Vec<(Spanned<String>, Spanned<Value>)>),
}

impl Value {
    /// The kind's name for diagnostics: `string`, `boolean`, `integer`, `number`, `list` or
    /// `mapping`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Float(_) => "number",
            Self::Seq(_) => "list",
            Self::Map(_) => "mapping",
        }
    }

    /// The value under `key` when this is a mapping.
    pub fn get(&self, key: &str) -> Option<&Spanned<Value>> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k.value == key).map(|(_, v)| v),
            _ => None,
        }
    }
}
