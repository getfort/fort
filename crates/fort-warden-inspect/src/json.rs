//! The strict JSON value and its parser (design/02 §5.2, MCP-006, MCP-007).
//!
//! The tool server parses the original bytes while policy evaluates this parse, so the parser
//! refuses anything a mainstream parser could read differently. It is hand-written over the bytes
//! so every refusal is typed, syntax errors carry a byte offset, and the 2^53 − 1 bound is
//! checked on the exact decimal text, not on a rounded double. It keeps an explicit stack instead
//! of recursing, so parsing uses no thread stack per level. `json_tests.rs` checks it against
//! `serde_json`.

use std::collections::HashSet;
use std::fmt;

use crate::error::ParseError;
use crate::limits::ParseLimits;

/// Strict JSON value: object member order preserved; duplicate keys are rejected by the
/// parser, so they never occur in a parsed value. Dropping, cloning or comparing a value recurses
/// once per nesting level, which stays shallow because `[gate.limits]` caps `max_depth` at 128
/// (design/02 §9).
#[derive(Clone, PartialEq)]
pub enum JsonValue {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A finite number within ±(2^53 − 1) when parsed (MCP-007).
    Number(f64),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<JsonValue>),
    /// An object, members in source order.
    Object(Vec<(String, JsonValue)>),
}

/// Prints only the shape, never a value: tool arguments stay out of logs (SEC-002).
impl fmt::Debug for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Bool(_) => f.write_str("Bool(..)"),
            Self::Number(_) => f.write_str("Number(..)"),
            Self::String(s) => write!(f, "String({} bytes)", s.len()),
            Self::Array(a) => write!(f, "Array({} items)", a.len()),
            Self::Object(m) => write!(f, "Object({} members)", m.len()),
        }
    }
}

/// 2^53 − 1, the largest magnitude a double holds exactly (MCP-007, R17), as decimal digits.
const MAX_SAFE: &[u8; 16] = b"9007199254740991";

/// Parses one JSON value from `bytes` under `limits` (design/02 §5.2). The body size limit is
/// `parse_mcp`'s (§5.1 step 5).
pub fn parse(bytes: &[u8], limits: &ParseLimits) -> Result<JsonValue, ParseError> {
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        return Err(ParseError::Bom);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::Utf8)?;
    let mut p = Parser {
        text,
        s: bytes,
        pos: 0,
        limits,
        values: 0,
    };
    let value = p.run()?;
    p.skip_ws();
    if p.pos < bytes.len() {
        return Err(ParseError::TrailingData);
    }
    Ok(value)
}

/// An open container.
enum Frame {
    Array(Vec<JsonValue>),
    Object(ObjectFrame),
}

/// An open object: its members so far, every key seen, and the key awaiting its value.
#[derive(Default)]
struct ObjectFrame {
    members: Vec<(String, JsonValue)>,
    keys: HashSet<String>,
    key: String,
}

impl Frame {
    fn into_value(self) -> JsonValue {
        match self {
            Self::Array(items) => JsonValue::Array(items),
            Self::Object(o) => JsonValue::Object(o.members),
        }
    }
}

/// What follows a value inside a container.
enum After {
    /// `,`: another member follows.
    Next,
    /// The closing bracket: the container is complete.
    Closed,
}

struct Parser<'a> {
    /// The body; valid UTF-8, checked before parsing.
    text: &'a str,
    s: &'a [u8],
    pos: usize,
    limits: &'a ParseLimits,
    values: usize,
}

impl Parser<'_> {
    /// Reads values until the root is complete. An opened container pushes a frame; a finished
    /// value is attached to the top frame, which may close it in turn.
    fn run(&mut self) -> Result<JsonValue, ParseError> {
        let mut stack: Vec<Frame> = Vec::new();
        loop {
            let Some(mut value) = self.value(&mut stack)? else {
                continue;
            };
            loop {
                let Some(top) = stack.last_mut() else {
                    return Ok(value);
                };
                if let After::Next = self.attach(top, value)? {
                    break;
                }
                value = stack.pop().ok_or_else(|| self.syntax())?.into_value();
            }
        }
    }

    /// One value: a scalar or an empty container (`Some`), or an opened container (`None`).
    fn value(&mut self, stack: &mut Vec<Frame>) -> Result<Option<JsonValue>, ParseError> {
        self.skip_ws();
        let Some(&b) = self.s.get(self.pos) else {
            return Err(self.syntax());
        };
        self.values += 1;
        if self.values > self.limits.max_members {
            return Err(ParseError::TooManyMembers);
        }
        let scalar = match b {
            b'[' | b'{' => return self.open(b, stack),
            b'"' => JsonValue::String(self.string()?),
            b't' => self.literal(b"true", JsonValue::Bool(true))?,
            b'f' => self.literal(b"false", JsonValue::Bool(false))?,
            b'n' => self.literal(b"null", JsonValue::Null)?,
            b'-' | b'0'..=b'9' => JsonValue::Number(self.number()?),
            _ => return Err(self.syntax()),
        };
        Ok(Some(scalar))
    }

    /// Opens `[` or `{` at the current byte; the root is depth 1.
    fn open(&mut self, b: u8, stack: &mut Vec<Frame>) -> Result<Option<JsonValue>, ParseError> {
        if stack.len() >= usize::from(self.limits.max_depth) {
            return Err(ParseError::DepthExceeded);
        }
        self.pos += 1;
        self.skip_ws();
        if b == b'[' {
            if self.eat(b']') {
                return Ok(Some(JsonValue::Array(Vec::new())));
            }
            stack.push(Frame::Array(Vec::new()));
        } else {
            if self.eat(b'}') {
                return Ok(Some(JsonValue::Object(Vec::new())));
            }
            let mut o = ObjectFrame::default();
            o.key = self.key(&mut o.keys)?;
            stack.push(Frame::Object(o));
        }
        Ok(None)
    }

    /// `"key"` and `:`. `DuplicateKey` for a key the object already has after unescaping and
    /// case folding (`env` and `ENV`: a server that matches keys ignoring case would take the
    /// last), or a key holding U+0000 (a server that cuts keys there would see `a` twice in
    /// `{"a\u0000":1,"a":2}`).
    fn key(&mut self, keys: &mut HashSet<String>) -> Result<String, ParseError> {
        self.skip_ws();
        if self.s.get(self.pos) != Some(&b'"') {
            return Err(self.syntax());
        }
        let key = self.string()?;
        if key.contains('\0') || !keys.insert(fold(&key)) {
            return Err(ParseError::DuplicateKey);
        }
        self.skip_ws();
        if !self.eat(b':') {
            return Err(self.syntax());
        }
        Ok(key)
    }

    /// Adds `value` to `top`, then reads `,` (and an object's next key) or the closing bracket.
    fn attach(&mut self, top: &mut Frame, value: JsonValue) -> Result<After, ParseError> {
        let close = match top {
            Frame::Array(items) => {
                items.push(value);
                b']'
            }
            Frame::Object(o) => {
                o.members.push((std::mem::take(&mut o.key), value));
                b'}'
            }
        };
        self.skip_ws();
        if self.eat(close) {
            return Ok(After::Closed);
        }
        if !self.eat(b',') {
            return Err(self.syntax());
        }
        if let Frame::Object(o) = top {
            o.key = self.key(&mut o.keys)?;
        }
        Ok(After::Next)
    }

    /// A string at the opening quote, unescaped; its decoded length is bounded.
    fn string(&mut self) -> Result<String, ParseError> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            let start = self.pos;
            while self
                .s
                .get(self.pos)
                .is_some_and(|&b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.pos += 1;
            }
            // Stops only at ASCII bytes, so the run is whole characters. The length is checked
            // before the copy.
            let run = self
                .text
                .get(start..self.pos)
                .ok_or_else(|| self.syntax())?;
            if out.len().saturating_add(run.len()) > self.limits.max_string_bytes {
                return Err(ParseError::StringTooLong);
            }
            out.push_str(run);
            match self.s.get(self.pos) {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    out.push(self.escape()?);
                    self.check_len(&out)?;
                }
                // A raw control character or the end of the body.
                _ => return Err(self.syntax()),
            }
        }
    }

    fn check_len(&self, s: &str) -> Result<(), ParseError> {
        if s.len() > self.limits.max_string_bytes {
            return Err(ParseError::StringTooLong);
        }
        Ok(())
    }

    /// The character after a backslash.
    fn escape(&mut self) -> Result<char, ParseError> {
        let at = self.pos;
        let b = self.s.get(at).copied().ok_or_else(|| self.syntax())?;
        self.pos += 1;
        Ok(match b {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => return self.unicode(),
            _ => return Err(ParseError::Syntax { offset: at }),
        })
    }

    /// `\uXXXX`, joining a surrogate pair; any unpaired surrogate is `LoneSurrogate`.
    fn unicode(&mut self) -> Result<char, ParseError> {
        let hi = self.hex4()?;
        let code = match hi {
            0xD800..=0xDBFF => {
                if !self
                    .s
                    .get(self.pos..)
                    .is_some_and(|r| r.starts_with(b"\\u"))
                {
                    return Err(ParseError::LoneSurrogate);
                }
                self.pos += 2;
                let lo = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                    return Err(ParseError::LoneSurrogate);
                }
                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
            }
            0xDC00..=0xDFFF => return Err(ParseError::LoneSurrogate),
            _ => hi,
        };
        char::from_u32(code).ok_or(ParseError::LoneSurrogate)
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut v = 0;
        for _ in 0..4 {
            let digit = self
                .s
                .get(self.pos)
                .and_then(|&b| char::from(b).to_digit(16))
                .ok_or_else(|| self.syntax())?;
            v = v * 16 + digit;
            self.pos += 1;
        }
        Ok(v)
    }

    /// A number per RFC 8259's grammar; overflow is `NonFiniteNumber`, an exact magnitude above
    /// 2^53 − 1 is `NumberOutOfRange`, and `-0` is stored as `0`.
    fn number(&mut self) -> Result<f64, ParseError> {
        let start = self.pos;
        self.eat(b'-');
        if !self.eat(b'0') {
            self.digits()?;
        }
        if self.eat(b'.') {
            self.digits()?;
        }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            self.digits()?;
        }
        let text = self
            .text
            .get(start..self.pos)
            .ok_or_else(|| self.syntax())?;
        let v: f64 = text
            .parse()
            .map_err(|_| ParseError::Syntax { offset: start })?;
        if !v.is_finite() {
            return Err(ParseError::NonFiniteNumber);
        }
        if above_max_safe(text) {
            return Err(ParseError::NumberOutOfRange);
        }
        // IEEE-754: −0 + 0 = +0, every other value is unchanged.
        Ok(v + 0.0)
    }

    /// One or more ASCII digits.
    fn digits(&mut self) -> Result<(), ParseError> {
        let start = self.pos;
        while self.s.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.syntax());
        }
        Ok(())
    }

    fn literal(&mut self, word: &[u8], v: JsonValue) -> Result<JsonValue, ParseError> {
        if !self.s.get(self.pos..).is_some_and(|r| r.starts_with(word)) {
            return Err(self.syntax());
        }
        self.pos += word.len();
        Ok(v)
    }

    fn eat(&mut self, b: u8) -> bool {
        let hit = self.s.get(self.pos) == Some(&b);
        if hit {
            self.pos += 1;
        }
        hit
    }

    fn skip_ws(&mut self) {
        while matches!(self.s.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn syntax(&self) -> ParseError {
        ParseError::Syntax { offset: self.pos }
    }
}

/// A key's case-insensitive form, for duplicate detection. Each character becomes
/// `lower(upper(c))` when both mappings give one character, else `lower(c)` when that gives one,
/// else itself. Characters equal under Unicode simple case folding share a form (`S`, `s`, `ſ`;
/// `K`, `k` and the Kelvin sign; `Σ`, `σ`, `ς`), so keys a case-insensitive server would merge
/// collide here. A few pairs simple folding keeps apart also collide (`ı` and `i`): it refuses
/// more, never less. `json_fold_tests.rs` checks this against every `C` and `S` entry of the
/// vendored Unicode 17.0.0 `CaseFolding.txt` (`third_party/unicode/`): the three in
/// [`fold_char`]'s table are the only ones no case mapping links.
fn fold(key: &str) -> String {
    key.chars().map(fold_char).collect()
}

fn fold_char(c: char) -> char {
    // Simple folds (status S) that no single-character case mapping links.
    match c {
        '\u{1FD3}' => return '\u{0390}',
        '\u{1FE3}' => return '\u{03B0}',
        '\u{FB05}' => return '\u{FB06}',
        _ => {}
    }
    single(c.to_uppercase())
        .and_then(|u| single(u.to_lowercase()))
        .or_else(|| single(c.to_lowercase()))
        .unwrap_or(c)
}

/// The only character of `it`, if it has exactly one.
fn single(mut it: impl Iterator<Item = char>) -> Option<char> {
    let c = it.next()?;
    it.next().is_none().then_some(c)
}

/// Whether the number `text` (already valid JSON) has a magnitude above 2^53 − 1, decided on its
/// decimal digits, so `9007199254740991.4` is above although it rounds to 2^53 − 1.
fn above_max_safe(text: &str) -> bool {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exp) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: Vec<u8> = int.bytes().chain(frac.bytes()).collect();
    let Some(lead) = digits.iter().position(|&d| d != b'0') else {
        return false; // zero, whatever the exponent
    };
    // A huge exponent saturates; the double already overflowed or underflowed by then.
    let exp = exp.parse::<i64>().unwrap_or(if exp.starts_with('-') {
        i64::MIN
    } else {
        i64::MAX
    });
    let int_len = i64::try_from(int.len()).unwrap_or(i64::MAX);
    let lead_len = i64::try_from(lead).unwrap_or(i64::MAX);
    // Digits before the decimal point once leading zeros are dropped and the exponent applied.
    let point = int_len.saturating_sub(lead_len).saturating_add(exp);
    let significant = digits.get(lead..).unwrap_or_default();
    match point.cmp(&16) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            let padded = |i: usize| significant.get(i).copied().unwrap_or(b'0');
            let head: Vec<u8> = (0..16).map(padded).collect();
            match head.as_slice().cmp(MAX_SAFE.as_slice()) {
                std::cmp::Ordering::Equal => significant.iter().skip(16).any(|&d| d != b'0'),
                order => order == std::cmp::Ordering::Greater,
            }
        }
    }
}

#[cfg(test)]
#[path = "json_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "json_fold_tests.rs"]
mod fold_tests;
