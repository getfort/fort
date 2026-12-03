//! The suites name the guard's nft table only through `util::GUARD_TABLE` (ARC-006): the scan of
//! the control and ops sources for a literal table name, and the scan's own check. Moved out of
//! `support_tests.rs` (ARC-008).

use std::path::Path;

fn root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// Every `.rs` file under `dir`.
fn rust_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    found
}

/// The 1-based lines of `text` that name the guard table after `inet`: the word, then (past
/// spaces, commas and quotes) `fort-e2e` or `fort_e2e`. That covers a `table <family> <name> {`
/// header, an `nft` argument list, and a fixture.
fn table_literals(text: &str) -> Vec<usize> {
    let names = ["fort-e2e", "fort_e2e"];
    let skipped = |c: char| c.is_whitespace() || c == ',' || c == '"';
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            line.match_indices("inet").any(|(at, word)| {
                let after = line.get(at + word.len()..).unwrap_or("");
                let after = after.trim_start_matches(skipped);
                names.iter().any(|n| after.starts_with(n))
            })
        })
        .map(|(n, _)| n + 1)
        .collect()
}

#[test]
fn the_table_literal_check_sees_each_form_and_only_those() {
    // The samples are built from pieces, so this file does not match its own scan.
    let join = |parts: &[&str]| parts.concat();
    let header = join(&["table ", "inet", " fort", "-e2e {"]);
    let argument = join(&[
        "&[\"add\", \"",
        "inet",
        "\", \"fort",
        "_e2e\", \"guarded_uids\"],",
    ]);
    assert_eq!(
        table_literals(&format!("a\n{header}\nb\n{argument}")),
        [2, 4]
    );
    // Other uses of the same words are not table names.
    let others = join(&[
        "type ",
        "inet",
        "_service\n/run/fort",
        "-e2e/pem\nfort",
        "-e2e/sre-agent@sha256:ab",
    ]);
    assert!(table_literals(&others).is_empty());
}

#[test]
fn the_suites_name_the_guard_table_through_the_shared_constant() {
    // contract: ARC-006 (the guard's nft table is `util::GUARD_TABLE`, which enforcement's
    // `guard_tests` keeps equal to the runner's; a literal went stale when M18a renamed it, in
    // an nft argument list and again in the ops firewall snapshot's table header)
    let tests = root().join("tests/e2e/harness/tests");
    let mut offenders = Vec::new();
    for suite in ["control", "ops"] {
        for file in rust_files(&tests.join(suite)) {
            let text = std::fs::read_to_string(&file).unwrap();
            for line in table_literals(&text) {
                offenders.push(format!("{}:{line}", file.display()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these lines name the guard table literally, not through util::GUARD_TABLE: {offenders:#?}"
    );
}
