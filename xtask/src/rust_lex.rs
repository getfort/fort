//! A small Rust lexer: tells code, comments and string literals apart, so the source rules
//! never match inside a comment and the size check counts only code lines (ARC-008).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Code,
    Comment,
    Str,
}

/// A string literal (normal, byte, C or raw).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrLit {
    /// Byte offset of the literal's first character (prefix or quote).
    pub start: usize,
    /// 1-based line of `start`.
    pub line: usize,
    /// The text between the quotes, escapes left as written.
    pub value: String,
    /// Whether it is a raw literal (`r"…"`, `r#"…"#`), whose text has no escapes.
    pub raw: bool,
}

impl StrLit {
    /// The characters the literal denotes, with its escapes resolved (`\x2e`, `\u{20}`,
    /// `\n`, `\\`, a `\` line continuation), so escaping a character hides nothing from a
    /// rule.
    pub fn decoded(&self) -> String {
        if self.raw {
            return self.value.clone();
        }
        let mut out = String::with_capacity(self.value.len());
        let mut chars = self.value.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            let code = match chars.next() {
                Some('n') => Some('\n'),
                Some('t') => Some('\t'),
                Some('r') => Some('\r'),
                Some('0') => Some('\0'),
                Some('x') => {
                    let hex: String = chars.by_ref().take(2).collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                Some('u') => {
                    let hex: String = chars
                        .by_ref()
                        .skip_while(|&h| h == '{')
                        .take_while(|&h| h != '}')
                        .filter(|&h| h != '_')
                        .collect();
                    u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32)
                }
                Some('\n') => {
                    while chars.peek().is_some_and(|c| c.is_whitespace()) {
                        chars.next();
                    }
                    None
                }
                other => other,
            };
            out.extend(code);
        }
        out
    }
}

/// A lexed source file. `code` and `code_and_strings` have the same byte offsets as the
/// source: hidden characters are replaced by spaces, newlines are kept.
#[derive(Debug, Clone)]
pub struct Lexed {
    /// Code only: comments and string literals blanked.
    pub code: String,
    /// Code and string literals: comments blanked.
    pub code_and_strings: String,
    /// Every string literal, in order.
    pub strings: Vec<StrLit>,
    /// Lines with any code or string character (ARC-008 counted lines).
    pub counted_lines: usize,
    line_starts: Vec<usize>,
}

impl Lexed {
    /// 1-based line of byte `offset`.
    pub fn line_of(&self, offset: usize) -> usize {
        self.line_starts.partition_point(|&start| start <= offset)
    }
}

type Chars = [(usize, char)];

fn at(chars: &Chars, i: usize) -> Option<char> {
    chars.get(i).map(|&(_, c)| c)
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Lexes `src`.
pub fn lex(src: &str) -> Lexed {
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let mut class = vec![Class::Code; chars.len()];
    let mut strings = Vec::new();
    let line_starts = line_starts(src);
    let mut i = 0;
    while i < chars.len() {
        let (end, kind) = token_at(&chars, i);
        if let Some(kind) = kind {
            mark(&mut class, i, end, kind);
            if let (Class::Str, Some(lit)) = (kind, string_value(&chars, i, end)) {
                let start = chars.get(i).map_or(0, |&(o, _)| o);
                let line = line_starts.partition_point(|&s| s <= start);
                let raw = literal_prefix(&chars, i).is_some_and(|(_, raw)| raw);
                strings.push(StrLit {
                    start,
                    line,
                    value: lit,
                    raw,
                });
            }
            i = end;
        } else {
            i += 1;
        }
    }
    build(src, &chars, &class, strings, line_starts)
}

fn line_starts(src: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(src.match_indices('\n').map(|(o, _)| o + 1))
        .collect()
}

fn mark(class: &mut [Class], from: usize, to: usize, kind: Class) {
    for slot in class.iter_mut().take(to).skip(from) {
        *slot = kind;
    }
}

/// The token starting at `i`, if it is a comment or literal: (end index, class).
fn token_at(chars: &Chars, i: usize) -> (usize, Option<Class>) {
    let c = at(chars, i);
    let next = at(chars, i + 1);
    match (c, next) {
        (Some('/'), Some('/')) => (line_end(chars, i), Some(Class::Comment)),
        (Some('/'), Some('*')) => (block_end(chars, i), Some(Class::Comment)),
        (Some('\''), _) => char_lit_end(chars, i).map_or((i + 1, None), |e| (e, Some(Class::Str))),
        _ => string_end(chars, i).map_or((i + 1, None), |e| (e, Some(Class::Str))),
    }
}

fn line_end(chars: &Chars, mut i: usize) -> usize {
    while at(chars, i).is_some_and(|c| c != '\n') {
        i += 1;
    }
    i
}

fn block_end(chars: &Chars, mut i: usize) -> usize {
    let mut depth = 0usize;
    while let Some(c) = at(chars, i) {
        let next = at(chars, i + 1);
        if c == '/' && next == Some('*') {
            depth += 1;
            i += 2;
        } else if c == '*' && next == Some('/') {
            depth = depth.saturating_sub(1);
            i += 2;
            if depth == 0 {
                return i;
            }
        } else {
            i += 1;
        }
    }
    i
}

/// A char literal (`'a'`, `'\n'`, `'"'`); `None` for a lifetime or label.
fn char_lit_end(chars: &Chars, i: usize) -> Option<usize> {
    match (at(chars, i + 1), at(chars, i + 2)) {
        (Some('\\'), _) => (i + 3..i + 14)
            .find(|&k| at(chars, k) == Some('\''))
            .map(|k| k + 1),
        (Some(_), Some('\'')) => Some(i + 3),
        _ => None,
    }
}

/// Where the string literal starting at `i` ends, if one starts there.
fn string_end(chars: &Chars, i: usize) -> Option<usize> {
    if i > 0 && at(chars, i - 1).is_some_and(is_ident) {
        return None;
    }
    let (body, raw) = literal_prefix(chars, i)?;
    if raw {
        let hashes = chars.get(body..).map_or(0, |rest| {
            rest.iter().take_while(|&&(_, c)| c == '#').count()
        });
        let open = body + hashes;
        (at(chars, open) == Some('"')).then_some(())?;
        let close = (open + 1..chars.len()).find(|&k| {
            at(chars, k) == Some('"') && (1..=hashes).all(|h| at(chars, k + h) == Some('#'))
        });
        Some(close.map_or(chars.len(), |k| k + 1 + hashes))
    } else {
        let mut k = body + 1;
        while let Some(c) = at(chars, k) {
            match c {
                '\\' => k += 2,
                '"' => return Some(k + 1),
                _ => k += 1,
            }
        }
        Some(k)
    }
}

/// For a literal at `i`: (index after the prefix letters, raw?). `None` if no literal.
fn literal_prefix(chars: &Chars, i: usize) -> Option<(usize, bool)> {
    let c0 = at(chars, i)?;
    let c1 = at(chars, i + 1);
    let c2 = at(chars, i + 2);
    match (c0, c1, c2) {
        ('"', _, _) => Some((i, false)),
        ('b' | 'c', Some('"'), _) => Some((i + 1, false)),
        ('r', Some('"' | '#'), _) => Some((i + 1, true)),
        ('b' | 'c', Some('r'), Some('"' | '#')) => Some((i + 2, true)),
        _ => None,
    }
}

/// The text between the quotes of the literal at `from..to`.
fn string_value(chars: &Chars, from: usize, to: usize) -> Option<String> {
    let open = (from..to).find(|&k| at(chars, k) == Some('"'))?;
    let close = (open + 1..to).rev().find(|&k| at(chars, k) == Some('"'))?;
    Some(
        chars
            .get(open + 1..close)?
            .iter()
            .map(|&(_, c)| c)
            .collect(),
    )
}

fn build(
    src: &str,
    chars: &Chars,
    class: &[Class],
    strings: Vec<StrLit>,
    line_starts: Vec<usize>,
) -> Lexed {
    let mut code = String::with_capacity(src.len());
    let mut code_and_strings = String::with_capacity(src.len());
    let mut lines_with_code = std::collections::BTreeSet::new();
    let mut line = 1;
    for (&(_, c), &kind) in chars.iter().zip(class) {
        if c == '\n' {
            line += 1;
            code.push('\n');
            code_and_strings.push('\n');
            continue;
        }
        let blank = " ".repeat(c.len_utf8());
        if kind == Class::Code {
            code.push(c);
        } else {
            code.push_str(&blank);
        }
        if kind == Class::Comment {
            code_and_strings.push_str(&blank);
        } else {
            code_and_strings.push(c);
        }
        if kind != Class::Comment && !c.is_whitespace() {
            lines_with_code.insert(line);
        }
    }
    Lexed {
        code,
        code_and_strings,
        strings,
        counted_lines: lines_with_code.len(),
        line_starts,
    }
}

/// Text with whitespace dropped, except one space between two identifier characters, so
/// `clippy :: disallowed_methods` reads `clippy::disallowed_methods` and `pub  use\n sqlx`
/// reads `pub use sqlx` (lex first: comments and literals are already blanks).
#[derive(Debug, Clone)]
pub struct Squeezed {
    /// The squeezed text.
    pub text: String,
    map: Vec<usize>,
}

impl Squeezed {
    /// Squeezes `src`.
    pub fn new(src: &str) -> Self {
        let mut text = String::with_capacity(src.len());
        let mut map = Vec::with_capacity(src.len());
        let mut gap = false;
        for (offset, c) in src.char_indices() {
            if c.is_whitespace() {
                gap = true;
                continue;
            }
            if gap && is_ident(c) && text.chars().next_back().is_some_and(is_ident) {
                text.push(' ');
                map.push(offset);
            }
            gap = false;
            text.push(c);
            map.extend(std::iter::repeat_n(offset, c.len_utf8()));
        }
        Self { text, map }
    }

    /// The offset in the original text of byte `i` of the squeezed text.
    pub fn offset(&self, i: usize) -> usize {
        self.map
            .get(i)
            .or_else(|| self.map.last())
            .copied()
            .unwrap_or(0)
    }
}
