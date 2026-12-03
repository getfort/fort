//! A small SQLite tokenizer and statement splitter for the migration lints. It tracks
//! `-- arc:dialect sqlite begin/end` blocks (design/15 §2.1.4) and keeps comments, which
//! carry the `arc:destructive` marker (ARC-013).

use crate::rules::sql::{DIALECT_BEGIN, DIALECT_END, DIALECT_PREFIX};

/// Token kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Keyword or bare identifier.
    Word,
    /// `'…'` string literal.
    Str,
    /// `"…"` or `` `…` `` identifier (or SQLite's double-quoted string).
    Quoted,
    /// Numeric literal.
    Number,
    /// `?`, `?1`, `:name`, `@name`, `$name`.
    Param,
    /// Any other character.
    Punct,
}

/// One token.
#[derive(Debug, Clone)]
pub struct Token {
    /// Kind.
    pub kind: Kind,
    /// Text as written (quotes included for strings).
    pub text: String,
    /// 1-based line.
    pub line: usize,
    /// Inside an `arc:dialect sqlite` block.
    pub dialect: bool,
}

impl Token {
    /// Whether this is the keyword or identifier `word` (ASCII case-insensitive).
    pub fn is(&self, word: &str) -> bool {
        self.kind == Kind::Word && self.text.eq_ignore_ascii_case(word)
    }

    /// Whether this is the punctuation character `c`.
    pub fn is_punct(&self, c: char) -> bool {
        self.kind == Kind::Punct && self.text.starts_with(c)
    }
}

/// A comment and its line.
#[derive(Debug, Clone)]
pub struct Comment {
    /// 1-based line.
    pub line: usize,
    /// Text without the `--` or `/* */`, trimmed.
    pub text: String,
}

/// One statement (without its `;`).
#[derive(Debug, Clone, Default)]
pub struct Statement {
    /// Tokens.
    pub tokens: Vec<Token>,
}

/// A lexed SQL text.
#[derive(Debug, Clone, Default)]
pub struct Sql {
    /// Statements in order.
    pub statements: Vec<Statement>,
    /// Comments in order.
    pub comments: Vec<Comment>,
    /// Malformed dialect markers: (line, problem).
    pub marker_errors: Vec<(usize, String)>,
}

struct Lexer<'a> {
    chars: Vec<char>,
    i: usize,
    line: usize,
    dialect: Option<usize>,
    out: &'a mut Sql,
    tokens: Vec<Token>,
}

/// Lexes `sql`, whose first line is line `first_line` of its file.
pub fn lex(sql: &str, first_line: usize) -> Sql {
    let mut out = Sql::default();
    let mut lexer = Lexer {
        chars: sql.chars().collect(),
        i: 0,
        line: first_line,
        dialect: None,
        out: &mut out,
        tokens: Vec::new(),
    };
    lexer.run();
    if let Some(line) = lexer.dialect {
        lexer
            .out
            .marker_errors
            .push((line, "dialect block is never closed".to_owned()));
    }
    let tokens = std::mem::take(&mut lexer.tokens);
    out.statements = split(tokens);
    out
}

impl Lexer<'_> {
    fn at(&self, k: usize) -> Option<char> {
        self.chars.get(k).copied()
    }

    fn run(&mut self) {
        while let Some(c) = self.at(self.i) {
            let next = self.at(self.i + 1);
            let start = self.i;
            let line = self.line;
            let kind = match (c, next) {
                ('\n', _) => {
                    self.line += 1;
                    self.i += 1;
                    continue;
                }
                (c, _) if c.is_whitespace() => {
                    self.i += 1;
                    continue;
                }
                ('-', Some('-')) => {
                    self.line_comment();
                    continue;
                }
                ('/', Some('*')) => {
                    self.block_comment();
                    continue;
                }
                ('\'', _) => self.quoted('\'', Kind::Str),
                ('"', _) => self.quoted('"', Kind::Quoted),
                ('`', _) => self.quoted('`', Kind::Quoted),
                (c, _) if c.is_ascii_digit() => self.run_of(Kind::Number),
                ('?' | ':' | '@' | '$', _) => {
                    self.i += 1;
                    self.run_of(Kind::Param)
                }
                (c, _) if c.is_alphabetic() || c == '_' => self.run_of(Kind::Word),
                _ => {
                    self.i += 1;
                    Kind::Punct
                }
            };
            let text: String = self
                .chars
                .get(start..self.i)
                .unwrap_or_default()
                .iter()
                .collect();
            self.tokens.push(Token {
                kind,
                text,
                line,
                dialect: self.dialect.is_some(),
            });
        }
    }

    fn run_of(&mut self, kind: Kind) -> Kind {
        while self.at(self.i).is_some_and(|c| {
            c.is_alphanumeric() || c == '_' || c == '$' || (kind == Kind::Number && c == '.')
        }) {
            self.i += 1;
        }
        kind
    }

    fn quoted(&mut self, quote: char, kind: Kind) -> Kind {
        self.i += 1;
        while let Some(c) = self.at(self.i) {
            self.i += 1;
            if c == '\n' {
                self.line += 1;
            } else if c == quote {
                if self.at(self.i) == Some(quote) {
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        kind
    }

    fn line_comment(&mut self) {
        let start = self.i + 2;
        while self.at(self.i).is_some_and(|c| c != '\n') {
            self.i += 1;
        }
        let text: String = self
            .chars
            .get(start..self.i)
            .unwrap_or_default()
            .iter()
            .collect();
        self.marker(text.trim());
        self.out.comments.push(Comment {
            line: self.line,
            text: text.trim().to_owned(),
        });
    }

    fn block_comment(&mut self) {
        let line = self.line;
        let start = self.i + 2;
        self.i += 2;
        while let Some(c) = self.at(self.i) {
            if c == '*' && self.at(self.i + 1) == Some('/') {
                break;
            }
            if c == '\n' {
                self.line += 1;
            }
            self.i += 1;
        }
        let text: String = self
            .chars
            .get(start..self.i)
            .unwrap_or_default()
            .iter()
            .collect();
        self.i += 2;
        self.out.comments.push(Comment {
            line,
            text: text.trim().to_owned(),
        });
    }

    fn marker(&mut self, text: &str) {
        if !text.starts_with(DIALECT_PREFIX) {
            return;
        }
        let problem = if text.starts_with(DIALECT_BEGIN) {
            self.dialect
                .replace(self.line)
                .map(|_| "dialect block opened inside another")
        } else if text.starts_with(DIALECT_END) {
            self.dialect
                .take()
                .map_or(Some("dialect block closed but never opened"), |_| None)
        } else {
            Some("unknown dialect marker (expected `arc:dialect sqlite begin` or `… end`)")
        };
        if let Some(problem) = problem {
            self.out.marker_errors.push((self.line, problem.to_owned()));
        }
    }
}

/// Splits tokens into statements at `;`, keeping `CREATE TRIGGER … BEGIN … END` whole.
fn split(tokens: Vec<Token>) -> Vec<Statement> {
    let mut out = Vec::new();
    let mut current = Statement::default();
    let mut depth = 0usize;
    for token in tokens {
        if token.is_punct(';') && depth == 0 {
            if !current.tokens.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            continue;
        }
        if is_trigger(&current.tokens) {
            if token.is("BEGIN") || token.is("CASE") {
                depth += 1;
            } else if token.is("END") {
                depth = depth.saturating_sub(1);
            }
        }
        current.tokens.push(token);
    }
    if !current.tokens.is_empty() {
        out.push(current);
    }
    out
}

/// Whether the statement so far is `CREATE [TEMP|TEMPORARY] TRIGGER …`.
pub fn is_trigger(tokens: &[Token]) -> bool {
    let words: Vec<&Token> = tokens.iter().take(3).collect();
    match words.as_slice() {
        [create, t, ..] if create.is("CREATE") && t.is("TRIGGER") => true,
        [create, temp, t] if create.is("CREATE") && (temp.is("TEMP") || temp.is("TEMPORARY")) => {
            t.is("TRIGGER")
        }
        _ => false,
    }
}
