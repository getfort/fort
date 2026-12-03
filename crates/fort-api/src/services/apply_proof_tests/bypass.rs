//! `api_013_no_bypass_in_production_code`: no environment variable, `cfg` attribute or
//! configuration key can switch the step-up check off (no feature gates, AGENTS non-negotiables).
//! A source scan of the apply enforcement modules: the whole file with comments and string
//! literals blanked and only the items marked `#[cfg(test)]` removed, so a test-only item in the
//! middle of a file hides nothing but itself. M08h3's challenge-creation modules
//! (`apply_stepup*.rs`) read the step-up configuration legitimately, so they are not scanned for
//! it; they are scanned instead for anything that could stage, spend or commit an apply.

use std::path::PathBuf;

/// The configuration an apply enforcement module may read: `(file, path)`, where a longer path
/// under it (a method call on the value) is the same read. An empty path is a whole `config`
/// handed to `landlock(..)`.
const ALLOWED: &[(&str, &str)] = &[
    ("apply.rs", "api.max_bundle_bytes"),
    ("apply.rs", "api.request_timeout"),
    ("apply.rs", ""),
    ("apply_commit.rs", ""),
    ("apply_env.rs", "openshell.landlock_compatibility"),
    ("apply_env.rs", ""),
    ("apply_proof.rs", "auth.slack_group_max_age"),
];

/// Text that must not appear in production code of an enforcement module.
const FORBIDDEN: &[&str] = &[
    "std::env",
    "env::var",
    "option_env!",
    "env!(",
    "cfg!(",
    "#[cfg(",
    "#![cfg(",
    "cfg_attr(",
];

/// The names a configuration can go by: the `config` field and the `cfg` parameter.
const CONFIG_WORDS: &[&str] = &["config", "cfg"];

/// What challenge creation must never do: stage, spend or commit an apply.
const NOT_IN_CHALLENGES: &[&str] = &[
    ".consume(",
    "consume_in(",
    "stage_apply(",
    "commit_apply(",
    "commit_rows(",
    "StepUpUse",
    "step_up_use",
];

/// `src` with comments and the contents of string and char literals replaced by spaces
/// (newlines kept), so a brace or a name inside text counts for nothing.
#[allow(
    clippy::too_many_lines,
    reason = "one lexer pass: comments, strings, chars, raw strings"
)]
fn blank(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let keep = |ch: char| if ch == '\n' { '\n' } else { ' ' };
    while i < c.len() {
        match (c[i], peek(&c, i, 1)) {
            ('/', Some('/')) => {
                while i < c.len() && c[i] != '\n' {
                    out.push(' ');
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                let mut depth = 0;
                while i < c.len() {
                    if c[i] == '/' && peek(&c, i, 1) == Some('*') {
                        depth += 1;
                        out.push_str("  ");
                        i += 2;
                    } else if c[i] == '*' && peek(&c, i, 1) == Some('/') {
                        depth -= 1;
                        out.push_str("  ");
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        out.push(keep(c[i]));
                        i += 1;
                    }
                }
            }
            ('r', Some('"' | '#')) if raw_start(&c, i) => {
                let hashes = c[i + 1..].iter().take_while(|x| **x == '#').count();
                let close: String = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                let close: Vec<char> = close.chars().collect();
                i += 2 + hashes;
                out.push_str(&" ".repeat(2 + hashes));
                while i < c.len() && !c[i..].starts_with(&close) {
                    out.push(keep(c[i]));
                    i += 1;
                }
                out.push_str(&" ".repeat(close.len().min(c.len() - i)));
                i = (i + close.len()).min(c.len());
            }
            ('"', _) => {
                out.push('"');
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' && i + 1 < c.len() {
                        out.push(' ');
                        i += 1;
                    }
                    out.push(keep(c[i]));
                    i += 1;
                }
                out.push('"');
                i += 1;
            }
            ('\'', _) if char_literal(&c, i) => {
                let end = if peek(&c, i, 1) == Some('\\') {
                    c[i + 2..]
                        .iter()
                        .position(|x| *x == '\'')
                        .map_or(i + 1, |p| i + 2 + p)
                } else {
                    i + 2
                };
                out.push_str(&" ".repeat(end - i + 1));
                i = end + 1;
            }
            (ch, _) => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// The char `k` places after `i`.
fn peek(c: &[char], i: usize, k: usize) -> Option<char> {
    c.get(i + k).copied()
}

/// Whether `r` at `i` starts a raw string (`r"` or `r#…"`), not an identifier ending in `r`.
fn raw_start(c: &[char], i: usize) -> bool {
    let prev_ident = i > 0 && (c[i - 1].is_alphanumeric() || c[i - 1] == '_');
    let after = c[i + 1..].iter().find(|x| **x != '#');
    !prev_ident && after == Some(&'"')
}

/// Whether the `'` at `i` opens a char literal (`'x'`, `'\n'`), not a lifetime.
fn char_literal(c: &[char], i: usize) -> bool {
    matches!(
        (c.get(i + 1), c.get(i + 2)),
        (Some('\\'), _) | (Some(_), Some('\''))
    )
}

/// `blanked` without the items marked `#[cfg(test)]`: the attribute, any attributes after it,
/// and the item up to its closing brace (or its `;`, for `mod tests;`).
fn without_test_items(blanked: &str) -> String {
    let mut text = blanked.to_owned();
    while let Some(start) = text.find("#[cfg(test)]") {
        let bytes = text.as_bytes();
        let mut at = start + "#[cfg(test)]".len();
        // Further attributes.
        loop {
            let rest = text[at..].trim_start();
            let skipped = text.len() - at - rest.len();
            if rest.starts_with("#[") {
                let close = rest.find(']').map_or(rest.len(), |p| p + 1);
                at += skipped + close;
            } else {
                break;
            }
        }
        // The item: to the first `;` or the matching `}` of the first `{`.
        let mut depth = 0usize;
        let mut end = text.len();
        for (k, b) in bytes.iter().enumerate().skip(at) {
            match b {
                b';' if depth == 0 => {
                    end = k + 1;
                    break;
                }
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        text.replace_range(start..end, " ");
    }
    text
}

/// The configuration paths read in `text`: every `config` or `cfg` word with its `.a.b` path.
/// An empty path (the whole value) is only allowed as the argument of the function `landlock(..)`
/// (a whole word, not `skip_landlock(..)`) or as a parameter declared `: &DaemonConfig`; the
/// flag says which of the two it was.
fn config_reads(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    for word in CONFIG_WORDS {
        let mut from = 0;
        while let Some(p) = text[from..].find(word) {
            let at = from + p;
            from = at + word.len();
            let before = at.checked_sub(1).map(|k| b[k]);
            if before.is_some_and(ident) || b.get(from).copied().is_some_and(ident) {
                continue;
            }
            let mut path = String::new();
            let mut k = from;
            while b.get(k) == Some(&b'.') {
                let seg: String = text[k + 1..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if seg.is_empty() {
                    break;
                }
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(&seg);
                k += 1 + seg.len();
            }
            let head = text[..at].trim_end_matches(['&', '.', 's']);
            let in_landlock = head
                .strip_suffix("landlock(")
                .is_some_and(|rest| !rest.as_bytes().last().copied().is_some_and(ident));
            let declared = text[from..].trim_start().starts_with(": &DaemonConfig");
            out.push((path, in_landlock || declared));
        }
    }
    out
}

/// What is wrong with the production text of enforcement module `file`.
pub(super) fn enforcement_findings(file: &str, src: &str) -> Vec<String> {
    let text = without_test_items(&blank(src));
    let mut found: Vec<String> = FORBIDDEN
        .iter()
        .filter(|t| text.contains(*t))
        .map(|t| format!("{file}: `{t}`"))
        .collect();
    for (path, whole_ok) in config_reads(&text) {
        let allowed = ALLOWED.iter().any(|(f, p)| {
            *f == file
                && if p.is_empty() {
                    path.is_empty() && whole_ok
                } else {
                    path == *p || path.starts_with(&format!("{p}."))
                }
        });
        if !allowed {
            found.push(format!("{file}: config path `{path}`"));
        }
    }
    found
}

/// What challenge-creation module `file` does that it must not.
pub(super) fn challenge_findings(file: &str, src: &str) -> Vec<String> {
    let text = without_test_items(&blank(src));
    NOT_IN_CHALLENGES
        .iter()
        .filter(|t| text.contains(*t))
        .map(|t| format!("{file}: `{t}`"))
        .collect()
}

fn services() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/services");
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("apply") && n.ends_with("rs") && !n.ends_with("_tests.rs"))
        .map(|n| {
            let text = std::fs::read_to_string(dir.join(&n)).unwrap();
            (n, text)
        })
        .collect();
    files.sort();
    files
}

// contract: API-013
#[test]
fn api_013_no_bypass_in_production_code() {
    let files = services();
    assert!(files.iter().any(|(n, _)| n == "apply_proof.rs"));
    assert!(
        files.iter().any(|(n, _)| n == "apply_changes.rs"),
        "a mid-file cfg(test) file"
    );
    let mut found = Vec::new();
    for (name, src) in &files {
        if name.starts_with("apply_stepup") {
            found.extend(challenge_findings(name, src));
        } else {
            found.extend(enforcement_findings(name, src));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
    // The challenge modules exist and were checked.
    assert!(
        files
            .iter()
            .filter(|(n, _)| n.starts_with("apply_stepup"))
            .count()
            >= 3
    );
}

// contract: API-013
#[test]
#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    reason = "one table of scanner cases"
)]
fn api_013_the_bypass_scanner_catches_what_it_should() {
    let bad = |src: &str| !enforcement_findings("apply_proof.rs", src).is_empty();
    // An environment variable, a `cfg!`, a feature gate.
    assert!(bad(
        "fn x() { let _ = std::env::var(\"FORT_SKIP_STEP_UP\"); }"
    ));
    assert!(bad("fn x() { if cfg!(debug_assertions) {} }"));
    assert!(bad("#[cfg(feature = \"skip\")]\nfn x() {}"));
    // An inner attribute and `cfg_attr` are gates too.
    assert!(bad(
        "mod m {\n#![cfg(not(debug_assertions))]\nfn admit() {}\n}"
    ));
    assert!(bad("#[cfg_attr(debug_assertions, inline)]\nfn x() {}"));
    // After a mid-file `#[cfg(test)] fn`, and after a `#[cfg(test)] mod tests;`.
    assert!(bad(
        "#[cfg(test)]\nfn fixture() {}\nfn x() { let _ = std::env::var(\"A\"); }"
    ));
    assert!(bad(
        "#[cfg(test)]\n#[path = \"t.rs\"]\nmod tests;\nfn x() { let _ = env!(\"A\"); }"
    ));
    // Inside the test item, even after a `}` in a string, it counts for nothing.
    assert!(!bad(
        "#[cfg(test)]\nfn t() { let s = \"}\"; let _ = std::env::var(\"A\"); }"
    ));
    assert!(!bad(
        "fn x() { let s = \"std::env::var\"; } // std::env::var"
    ));
    // The configuration: the listed reads pass; any other path, and any step_up path, fails.
    assert!(!bad("fn x(s: &S) { s.config.auth.slack_group_max_age; }"));
    assert!(bad("fn x(s: &S) { s.config.step_up.apply.proof_ttl; }"));
    assert!(
        bad("fn x(s: &S) { s.config.api.max_bundle_bytes; }"),
        "not listed for this file"
    );
    assert!(
        enforcement_findings("apply.rs", "fn x(s: &S) { s.config.api.request_timeout; }")
            .is_empty()
    );
    assert!(enforcement_findings("apply.rs", "fn x(s: &S) { landlock(&s.config); }").is_empty());
    assert!(!enforcement_findings("apply.rs", "fn x(s: &S) { other(&s.config); }").is_empty());
    // `landlock(` is a whole word; a bare `config` or `cfg` is only that call's argument or a
    // declared parameter; the `cfg` name is scanned like `config`.
    assert!(
        !enforcement_findings("apply.rs", "fn x(s: &S) { skip_landlock(&s.config); }").is_empty()
    );
    assert!(
        !enforcement_findings(
            "apply_env.rs",
            "fn x(config: &DaemonConfig) { let c = config; }"
        )
        .is_empty()
    );
    assert!(
        enforcement_findings(
            "apply_env.rs",
            "fn landlock(config: &DaemonConfig) -> u8 { config.openshell.landlock_compatibility }"
        )
        .is_empty()
    );
    assert!(
        enforcement_findings(
            "apply_commit.rs",
            "fn x(cfg: &DaemonConfig) { landlock(cfg); }"
        )
        .is_empty()
    );
    assert!(
        !enforcement_findings(
            "apply_commit.rs",
            "fn x(cfg: &DaemonConfig) { cfg.step_up.apply.proof_ttl; }"
        )
        .is_empty()
    );
    // Challenge creation: step-up configuration is fine; staging, spending and committing are not.
    assert!(
        challenge_findings("apply_stepup.rs", "fn x() { c.step_up.apply.proof_ttl; }").is_empty()
    );
    assert!(challenge_findings("apply_stepup.rs", "fn x() { consumed_at: None }").is_empty());
    assert!(!challenge_findings("apply_stepup.rs", "fn x() { repo.stage_apply(s); }").is_empty());
    assert!(!challenge_findings("apply_stepup.rs", "fn x() { repo.consume(a); }").is_empty());
}
