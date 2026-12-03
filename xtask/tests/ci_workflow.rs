//! The CI workflow's concurrency group (SPA-164): a run for a draft pull request must never
//! cancel the run for the same pull request once it is ready, because the draft run skips
//! every required check and a skipped check counts as passing. The test reads the real
//! `.github/workflows/ci.yml` and evaluates its `concurrency.group` for each kind of event.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use common::repo_root;

/// The pull request ref every simulated event runs on.
const PR_REF: &str = "refs/pull/1/merge";

/// The `concurrency.group` value of `.github/workflows/ci.yml`, as written.
fn concurrency_group() -> String {
    let path = repo_root().join(".github/workflows/ci.yml");
    let text = fs::read_to_string(&path).unwrap();
    let mut lines = text.lines().skip_while(|line| *line != "concurrency:");
    assert!(
        lines.next().is_some(),
        "no top-level `concurrency:` in {}",
        path.display()
    );
    for line in lines {
        if !line.starts_with(char::is_whitespace) {
            break;
        }
        if let Some(group) = line.trim_start().strip_prefix("group:") {
            return group.trim().to_owned();
        }
    }
    panic!(
        "no `group:` under the top-level `concurrency:` in {}",
        path.display()
    );
}

/// `expr` with its expressions replaced as GitHub would for a run on `ref_`; `draft` is the
/// pull request's draft flag, `None` for a push (no pull request in the event).
fn resolve(expr: &str, ref_: &str, draft: Option<bool>) -> String {
    let state = if draft == Some(true) {
        "draft"
    } else {
        "ready"
    };
    let resolved = expr.replace("${{ github.ref }}", ref_).replace(
        "${{ github.event.pull_request.draft && 'draft' || 'ready' }}",
        state,
    );
    assert!(
        !resolved.contains("${{"),
        "unmodelled expression in the concurrency group: {expr}"
    );
    resolved
}

#[test]
fn ci_concurrency_separates_draft_from_ready() {
    // SPA-164 regression
    let group = concurrency_group();
    let draft = resolve(&group, PR_REF, Some(true));
    let ready = resolve(&group, PR_REF, Some(false));
    assert_ne!(
        draft, ready,
        "a draft run shares the ready run's group, so it can cancel it: {group}"
    );
    assert_eq!(
        ready,
        resolve(&group, PR_REF, Some(false)),
        "two ready runs must share a group, so a new push cancels the stale run: {group}"
    );
    assert_eq!(
        resolve(&group, PR_REF, None),
        ready,
        "a push (no pull request) must resolve to the ready form: {group}"
    );
}
