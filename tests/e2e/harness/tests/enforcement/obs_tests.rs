//! SPA-681: the gateway's refusal is found although miette wraps it over journal lines.

use crate::obs::joined_contains;

const REFUSAL: &str = "middleware registration 'fort-mcp' could not connect";

#[test]
fn a_wrapped_refusal_is_found_across_its_lines() {
    // contract: ENF-020
    // As the x86 runner's journal (`-o cat`) printed it in run 45614718323.
    let lines: Vec<String> = [
        "Error:   × configuration error: middleware registration failed: middleware",
        "  │ registration 'fort-mcp' could not connect to https://127.0.0.1:7444",
    ]
    .map(str::to_owned)
    .to_vec();
    assert!(joined_contains(&lines, REFUSAL));
    // On one line, as before.
    let one = vec!["middleware registration 'fort-mcp' could not connect to x".to_owned()];
    assert!(joined_contains(&one, REFUSAL));
}

#[test]
fn another_registration_or_no_refusal_is_not_it() {
    // contract: ENF-020
    let other: Vec<String> = [
        "Error: middleware registration failed: middleware",
        "  │ registration 'fort-audit' could not connect to https://127.0.0.1:7444",
    ]
    .map(str::to_owned)
    .to_vec();
    assert!(!joined_contains(&other, REFUSAL));
    assert!(!joined_contains(&[], REFUSAL));
    let started = vec!["Starting OpenShell server bind=127.0.0.1:17670".to_owned()];
    assert!(!joined_contains(&started, REFUSAL));
}
