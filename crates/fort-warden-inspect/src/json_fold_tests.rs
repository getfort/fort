//! The key folding (`fold_char`) checked against Unicode's own data: the vendored
//! `CaseFolding.txt` (`third_party/unicode/`, see its NOTICE), built into the test binary.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use super::parse;
use crate::error::ParseError;
use crate::limits::ParseLimits;

const CASE_FOLDING: &str = include_str!("../../../third_party/unicode/CaseFolding.txt");
const NOTICE: &str = include_str!("../../../third_party/unicode/NOTICE");

/// The simple folds (status `C` and `S`) of `CASE_FOLDING`, as (code, mapping). Full (`F`) and
/// Turkic (`T`) folds are skipped; any other line shape fails, so a format change is not
/// silently skipped.
fn simple_folds() -> Vec<(char, char)> {
    let mut out = Vec::new();
    for line in CASE_FOLDING.lines() {
        let data = line.split_once('#').map_or(line, |(d, _)| d);
        if data.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = data.split(';').map(str::trim).collect();
        match fields.as_slice() {
            [code, "C" | "S", mapping, ""] => out.push((scalar(code), scalar(mapping))),
            [_, "F" | "T", _, ""] => {}
            _ => panic!("unexpected CaseFolding.txt line: {line}"),
        }
    }
    out
}

/// The character whose code point is the hex `text`.
fn scalar(text: &str) -> char {
    u32::from_str_radix(text, 16)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or_else(|| panic!("not a code point: {text}"))
}

// contract: MCP-006 (keys equal under simple case folding are duplicates: owner decision on #102, SPA-329)
#[test]
fn mcp_006_fold_agrees_with_unicode_case_folding() {
    let folds = simple_folds();
    assert!(
        folds.len() >= 1_400,
        "only {} C/S lines read from CaseFolding.txt",
        folds.len()
    );
    let mut misses = Vec::new();
    for (code, mapping) in folds {
        // No C or S code point is `"`, `\` or a control character, so the raw text is valid JSON.
        let body = format!("{{\"{code}\":1,\"{mapping}\":2}}");
        if parse(body.as_bytes(), &ParseLimits::default()) != Err(ParseError::DuplicateKey) {
            misses.push(format!(
                "U+{:04X} -> U+{:04X}",
                u32::from(code),
                u32::from(mapping)
            ));
        }
    }
    assert!(misses.is_empty(), "keys not refused: {}", misses.join(", "));
}

// contract: MCP-006
#[test]
fn case_folding_fixture_matches_toolchain_unicode() {
    let (major, minor, update) = char::UNICODE_VERSION;
    let want = format!("# CaseFolding-{major}.{minor}.{update}.txt");
    assert_eq!(
        CASE_FOLDING.lines().next(),
        Some(want.as_str()),
        "the toolchain's Unicode is {major}.{minor}.{update}: vendor that version's \
         CaseFolding.txt (see third_party/unicode/NOTICE)"
    );
}

#[test]
fn case_folding_fixture_matches_notice_sha256() {
    let digest = Sha256::digest(CASE_FOLDING.as_bytes());
    let hex = digest.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    assert!(
        NOTICE.lines().any(|l| l == format!("SHA-256: {hex}")),
        "CaseFolding.txt's SHA-256 is {hex}, not the one in third_party/unicode/NOTICE"
    );
}
