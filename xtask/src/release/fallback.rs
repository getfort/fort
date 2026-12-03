//! A third-party crate or npm package that ships no licence file of its own (SPA-670, SPA-673).
//! Its notice is the standard text, from [`LICENCE_TEXTS`], of one alternative of its declared
//! licence, elected here, under the holder's copyright lines that [`COPYRIGHTS`] records for each
//! of that alternative's licence ids. Only [`NOTICE_FREE`] licences may go without a line: every
//! other licence (MIT, BSD, ISC and any added later) refuses the release without one.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use super::notices::{LICENCE_TEXTS, spdx_ids};
use super::sbom::Crate;
use crate::report::Finding;

/// The reviewed copyright lines, in [`LICENCE_TEXTS`]: `[[package]]` tables of `name`,
/// `version`, `source` and `lines`, a table of licence id → the holder's lines for it.
pub const COPYRIGHTS: &str = "copyrights.toml";

/// Licences whose standard text is a complete notice, with no holder's line to reproduce. Every
/// other licence id needs its lines in [`COPYRIGHTS`]. Compared ignoring ASCII case.
pub const NOTICE_FREE: [&str; 5] = [
    "0BSD",
    "Apache-2.0",
    "CC0-1.0",
    "LLVM-exception",
    "Unlicense",
];

fn notice_free(id: &str) -> bool {
    NOTICE_FREE.iter().any(|f| f.eq_ignore_ascii_case(id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Copyrights {
    #[serde(default)]
    package: Vec<Recorded>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    name: String,
    version: String,
    source: String,
    lines: BTreeMap<String, Vec<String>>,
}

/// `(name, version)` → lower-cased licence id → the holder's lines.
pub type Lines = BTreeMap<(String, String), BTreeMap<String, Vec<String>>>;

/// [`COPYRIGHTS`] in `texts`; a missing file records nothing. Refuses a file that does not parse,
/// an entry with no source, no licence id, a blank id or an id with no line, and a package or an id
/// (ignoring case) listed twice.
pub fn copyrights(texts: &Path) -> Result<Lines, Finding> {
    let path = texts.join(COPYRIGHTS);
    let bad = |m: String| Finding::new("RELEASE", m).at(path.display().to_string());
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lines::new()),
        Err(e) => return Err(bad(format!("cannot read: {e}"))),
    };
    let parsed: Copyrights = toml::from_str(&text).map_err(|e| bad(e.message().to_owned()))?;
    let mut out = Lines::new();
    for p in parsed.package {
        let name = format!("{}@{}", p.name, p.version);
        let blank = |l: &Vec<String>| l.iter().all(|line| line.trim().is_empty());
        if p.source.trim().is_empty() || p.lines.is_empty() || p.lines.values().any(blank) {
            return Err(bad(format!(
                "{name} needs its source and, for each licence id, its copyright lines"
            )));
        }
        let mut by_id = BTreeMap::new();
        for (id, lines) in p.lines {
            if id.trim().is_empty() {
                return Err(bad(format!(
                    "{name} records lines under a blank licence id"
                )));
            }
            if by_id.insert(id.to_ascii_lowercase(), lines).is_some() {
                return Err(bad(format!("{name} lists `{id}` twice")));
            }
        }
        if out.insert((p.name, p.version), by_id).is_some() {
            return Err(bad(format!("{name} is listed twice")));
        }
    }
    Ok(out)
}

/// The alternatives of a licence expression's top-level `OR` (or the legacy `/`), each as its SPDX
/// ids. Operators compare ignoring ASCII case; an `OR` nested in parentheses, `/` mixed with `AND`
/// or `OR`, and a `,` keep the expression one alternative, which can only require more notices.
pub fn alternatives(expression: &str) -> Vec<Vec<String>> {
    split(expression).into_iter().map(|(_, ids)| ids).collect()
}

/// A licence expression's top-level `OR` (or legacy `/`) alternatives: each one's own text and its
/// SPDX ids. Operators compare ignoring ASCII case. An expression wrapped in one pair of
/// parentheses is unwrapped. An `OR` nested deeper, and any expression that mixes `/` with `AND`
/// or `OR`, or that has a `,`, stays one alternative: that can only require more notices, never
/// waive one.
fn split(expression: &str) -> Vec<(String, Vec<String>)> {
    let spaced = expression
        .replace('(', " ( ")
        .replace(')', " ) ")
        .replace('/', " / ")
        .replace(',', " , ");
    let mut tokens: Vec<&str> = spaced.split_whitespace().collect();
    let op = |t: &str, name: &str| t.eq_ignore_ascii_case(name);
    let mixed = tokens.contains(&",")
        || (tokens.contains(&"/") && tokens.iter().any(|t| op(t, "AND") || op(t, "OR")));
    if mixed {
        let ids = spdx_ids(expression);
        return if ids.is_empty() {
            Vec::new()
        } else {
            vec![(expression.trim().to_owned(), ids)]
        };
    }
    while tokens.first() == Some(&"(") && tokens.last() == Some(&")") && wraps(&tokens) {
        tokens = tokens
            .get(1..tokens.len() - 1)
            .map(<[&str]>::to_vec)
            .unwrap_or_default();
    }
    let mut parts: Vec<Vec<&str>> = vec![Vec::new()];
    let mut depth = 0_i32;
    for token in tokens {
        depth += i32::from(token == "(") - i32::from(token == ")");
        if depth == 0 && (token == "/" || op(token, "OR")) {
            parts.push(Vec::new());
        } else if let Some(last) = parts.last_mut() {
            last.push(token);
        }
    }
    parts
        .into_iter()
        .map(|part| {
            let text = part.join(" ").replace("( ", "(").replace(" )", ")");
            let ids = spdx_ids(&text);
            (text, ids)
        })
        .filter(|(_, ids)| !ids.is_empty())
        .collect()
}

/// Whether the parenthesis opening `tokens` closes only at its end.
fn wraps(tokens: &[&str]) -> bool {
    let mut depth = 0_i32;
    for (i, token) in tokens.iter().enumerate() {
        depth += i32::from(*token == "(") - i32::from(*token == ")");
        if depth == 0 {
            return i + 1 == tokens.len();
        }
    }
    false
}

/// The alternative Fort ships a fallback crate under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elected {
    /// Its text, as the declared expression gives it (`Apache-2.0 WITH LLVM-exception`).
    pub expression: String,
    /// Its licence ids, whose standard texts go in the notices.
    pub ids: Vec<String>,
    /// The holder's lines recorded for those ids, in id order.
    pub lines: Vec<String>,
    /// Whether the declared licence offered a choice (more than one alternative).
    pub chosen: bool,
}

/// What one alternative still lacks: ids with no standard text, and ids needing a notice with no
/// recorded line.
fn lacks(
    ids: &[String],
    texts: &Path,
    lines: Option<&BTreeMap<String, Vec<String>>>,
) -> (Vec<String>, Vec<String>) {
    let no_text = ids
        .iter()
        .filter(|id| !texts.join(format!("{id}.txt")).is_file())
        .cloned()
        .collect();
    let no_line = ids
        .iter()
        .filter(|id| !notice_free(id))
        .filter(|id| lines.is_none_or(|l| !l.contains_key(&id.to_ascii_lowercase())))
        .cloned()
        .collect();
    (no_text, no_line)
}

/// The first alternative of `c`'s declared licence whose every id has a standard text and, unless
/// [`NOTICE_FREE`], recorded lines. Refuses when none does, naming what the first one lacks, and
/// when [`COPYRIGHTS`] records lines under an id the declared licence does not name (an id of an
/// alternative not elected is fine).
pub fn elect(c: &Crate, texts: &Path, recorded: &Lines) -> Result<Elected, Finding> {
    let declared = c.license.as_deref().unwrap_or("");
    let alts = split(declared);
    let lines = recorded.get(&(c.name.clone(), c.version.clone()));
    let refuse = |m: String| Finding::new("RELEASE", m).at(c.dir.display().to_string());
    let named: Vec<String> = spdx_ids(declared)
        .iter()
        .map(|id| id.to_ascii_lowercase())
        .collect();
    if let Some(stray) = lines.and_then(|l| l.keys().find(|id| !named.contains(id))) {
        return Err(refuse(format!(
            "{LICENCE_TEXTS}/{COPYRIGHTS} records lines for {} {} under `{stray}`, which its licence `{declared}` does not name",
            c.name, c.version
        )));
    }
    let Some((_, first)) = alts.first() else {
        return Err(refuse(format!(
            "{} {} ships no LICENSE, COPYING or NOTICE file, and {LICENCE_TEXTS} has no standard text for `its undeclared licence`",
            c.name, c.version
        )));
    };
    for (expression, ids) in &alts {
        if lacks(ids, texts, lines) == (Vec::new(), Vec::new()) {
            let recorded_for = |id: &String| {
                lines
                    .and_then(|l| l.get(&id.to_ascii_lowercase()))
                    .cloned()
                    .unwrap_or_default()
            };
            return Ok(Elected {
                expression: expression.clone(),
                ids: ids.clone(),
                lines: ids.iter().flat_map(recorded_for).collect(),
                chosen: alts.len() > 1,
            });
        }
    }
    let (no_text, no_line) = lacks(first, texts, lines);
    Err(refuse(if no_text.is_empty() {
        format!(
            "{} {} ships no licence file and falls back to the standard text of {}, which requires the holder's copyright notice; {LICENCE_TEXTS}/{COPYRIGHTS} records none for {}",
            c.name,
            c.version,
            first.join(" and "),
            no_line.join(", ")
        )
    } else {
        format!(
            "{} {} ships no LICENSE, COPYING or NOTICE file, and {LICENCE_TEXTS} has no standard text for `{}`",
            c.name,
            c.version,
            no_text.join(", ")
        )
    }))
}
