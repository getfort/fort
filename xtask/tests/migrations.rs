//! `check-migrations` (ARC-011, ARC-013) in a scratch git repository whose
//! `refs/remotes/origin/main` holds the design/15 migrations.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::Path;
use std::process::Command;

use common::{fixtures, scratch, strings, write};
use xtask::migrations::check_migrations;

const STATE: &str = "crates/fort-store/migrations/state/0001_initial.sql";
const LEDGER: &str = "crates/fort-store/migrations/ledger/0001_initial.sql";

fn git(root: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=xtask",
            "-c",
            "user.email=xtask@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

/// A repository with both 0001 migrations on `origin/main`.
fn repo(name: &str) -> std::path::PathBuf {
    let root = scratch(name);
    let sql = |f: &str| std::fs::read_to_string(fixtures().join("sql").join(f)).unwrap();
    write(&root, STATE, &sql("design15_state.sql"));
    write(&root, LEDGER, &sql("design15_ledger.sql"));
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "baseline"]);
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    root
}

#[test]
fn arc_011_unchanged_migrations_pass() {
    // contract: ARC-011
    let root = repo("mig-unchanged");
    let report = check_migrations(&root, "origin/main", false).unwrap();
    assert_eq!(strings(&report.findings), Vec::<String>::new());
    assert!(report.notes.is_empty());
}

#[test]
fn arc_011_migrations_immutable() {
    // contract: ARC-011 (design/15 §7: one byte changed in state/0001_initial.sql)
    let root = repo("mig-immutable");
    let path = root.join(STATE);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push(' ');
    std::fs::write(&path, text).unwrap();
    std::fs::remove_file(root.join(LEDGER)).unwrap();
    let report = check_migrations(&root, "origin/main", false).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            format!(
                "ARC-011: {LEDGER}: deleted relative to origin/main; applied migrations are immutable (add a new one)"
            ),
            format!(
                "ARC-011: {STATE}: changed relative to origin/main; applied migrations are immutable (add a new one)"
            ),
        ]
    );
}

#[test]
fn arc_013_additive_only_applies_to_added_migrations() {
    // contract: ARC-013 (only migrations added relative to the baseline are parsed)
    let root = repo("mig-additive");
    write(
        &root,
        "crates/fort-store/migrations/state/0002_drop.sql",
        "ALTER TABLE agents DROP COLUMN status_reason;\n",
    );
    let report = check_migrations(&root, "origin/main", false).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-013 M001: crates/fort-store/migrations/state/0002_drop.sql:1: DROP COLUMN agents.status_reason without `-- arc:destructive status_reason deprecated-in <version>`"
        ]
    );
}

#[test]
fn arc_011_missing_baseline_is_no_baseline() {
    // contract: ARC-011 (first PR: no origin/main); every migration is then "added"
    let root = repo("mig-no-baseline");
    let report = check_migrations(&root, "origin/does-not-exist", false).unwrap();
    assert_eq!(strings(&report.findings), Vec::<String>::new());
    assert_eq!(
        report.notes,
        ["no baseline: `origin/does-not-exist` not found, every migration is treated as new"]
    );
}

#[test]
fn arc_011_outside_a_git_repository_fails_closed() {
    // contract: ARC-011 (a check that cannot run never passes)
    let root = std::env::temp_dir().join(format!("xtask-mig-no-git-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    write(&root, STATE, "SELECT 1;\n");
    let in_repo = root.ancestors().any(|a| a.join(".git").exists());
    assert!(in_repo || check_migrations(&root, "origin/main", false).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn arc_011_missing_baseline_fails_in_ci() {
    // contract: ARC-011 (a broken fetch in CI must not turn the check green)
    let root = repo("mig-ci-no-baseline");
    assert!(check_migrations(&root, "origin/does-not-exist", true).is_err());
}

const MORE: &str = "crates/fort-store/migrations/state/0002_more.sql";
const MORE_SQL: &str = "CREATE TABLE more (id INTEGER NOT NULL PRIMARY KEY) STRICT;\n";

fn commit_all(root: &Path, message: &str) {
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", message]);
}

fn head(root: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn append_space(root: &Path, rel: &str) {
    let path = root.join(rel);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push(' ');
    std::fs::write(path, text).unwrap();
}

/// A branch cut before main gained `0002`: `origin/main` is one commit ahead of the checked-out
/// branch, which has the two `0001` migrations only.
fn behind_main(name: &str) -> std::path::PathBuf {
    let root = repo(name);
    git(&root, &["checkout", "-q", "-b", "next"]);
    write(&root, MORE, MORE_SQL);
    commit_all(&root, "main gains 0002");
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    git(&root, &["checkout", "-q", "-b", "pr", "HEAD~1"]);
    root
}

/// The shape CI checks out: a merge commit of a PR branch into the baseline commit (the PR
/// editing state `0001` when `edit_state`), checked out, while `origin/main` has moved on by a
/// commit that adds `0002`. Branch `next` is that main.
fn merge_ref(name: &str, edit_state: bool) -> std::path::PathBuf {
    let root = repo(name);
    let base = head(&root);
    git(&root, &["checkout", "-q", "-b", "pr"]);
    write(&root, "code.txt", "code\n");
    if edit_state {
        append_space(&root, STATE);
    }
    commit_all(&root, "the pull request");
    git(&root, &["checkout", "-q", "-b", "merge", &base]);
    git(&root, &["merge", "-q", "--no-ff", "pr", "-m", "merge ref"]);
    git(&root, &["checkout", "-q", "-b", "next", &base]);
    write(&root, MORE, MORE_SQL);
    commit_all(&root, "main gains 0002");
    git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    git(&root, &["checkout", "-q", "merge"]);
    root
}

/// What CI did before SPA-470: a depth-1 checkout of the merge commit and a depth-1 fetch of main.
fn shallow_ci_checkout(name: &str) -> std::path::PathBuf {
    let origin = merge_ref(&format!("{name}-origin"), false);
    let clone = scratch(&format!("{name}-ci"));
    let url = format!("file://{}", origin.display());
    git(
        &origin,
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            "--branch",
            "merge",
            &url,
            clone.to_str().unwrap(),
        ],
    );
    git(
        &clone,
        &[
            "fetch",
            "-q",
            "--no-tags",
            "--depth=1",
            "origin",
            "+refs/heads/next:refs/remotes/origin/main",
        ],
    );
    clone
}

fn finding(rel: &str, why: &str) -> String {
    format!(
        "ARC-011: {rel}: {why} relative to origin/main; applied migrations are immutable (add a new one)"
    )
}

#[test]
fn arc_011_branch_behind_main_passes() {
    // contract: ARC-011 (a migration main gained is not blamed on a branch that never had it)
    let root = behind_main("mig-behind");
    let report = check_migrations(&root, "origin/main", true).unwrap();
    assert_eq!(strings(&report.findings), Vec::<String>::new());
    assert!(report.notes.is_empty());
}

#[test]
fn arc_011_branch_behind_main_still_fails_on_a_real_delete() {
    // contract: ARC-011 (applied migrations are immutable, also on a branch behind main)
    let root = behind_main("mig-behind-delete");
    git(&root, &["rm", "-q", LEDGER]);
    commit_all(&root, "the branch deletes an applied migration");
    let report = check_migrations(&root, "origin/main", true).unwrap();
    assert_eq!(strings(&report.findings), [finding(LEDGER, "deleted")]);
}

#[test]
fn arc_011_branch_behind_main_still_fails_on_a_real_edit() {
    // contract: ARC-011 (applied migrations are immutable, also on a branch behind main)
    let root = behind_main("mig-behind-edit");
    append_space(&root, STATE);
    commit_all(&root, "the branch edits an applied migration");
    let report = check_migrations(&root, "origin/main", true).unwrap();
    assert_eq!(strings(&report.findings), [finding(STATE, "changed")]);
}

#[test]
fn arc_011_merge_commit_with_full_history_passes_and_fails_as_it_should() {
    // contract: ARC-011 (the CI shape once it fetches full history: a merge commit, main ahead)
    let clean = merge_ref("mig-merge-clean", false);
    let report = check_migrations(&clean, "origin/main", true).unwrap();
    assert_eq!(strings(&report.findings), Vec::<String>::new());
    let edited = merge_ref("mig-merge-edited", true);
    let report = check_migrations(&edited, "origin/main", true).unwrap();
    assert_eq!(strings(&report.findings), [finding(STATE, "changed")]);
}

#[test]
fn arc_011_shallow_checkout_in_ci_fails_closed() {
    // contract: ARC-011 (CI without a merge base is an error, never a pass and never a guess)
    let clone = shallow_ci_checkout("mig-shallow-ci");
    let err = check_migrations(&clone, "origin/main", true)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("no merge base") && err.contains("shallow"),
        "{err}"
    );
}

#[test]
fn arc_011_shallow_checkout_outside_ci_compares_with_the_tip() {
    // contract: ARC-011 (outside CI the strict fallback stays, with a note saying so)
    let clone = shallow_ci_checkout("mig-shallow-local");
    let report = check_migrations(&clone, "origin/main", false).unwrap();
    assert_eq!(
        report.notes,
        [
            "no merge base of HEAD and `origin/main` (shallow history?): compared with the tip of `origin/main`, which may name migrations this branch has not merged yet"
        ]
    );
    assert_eq!(strings(&report.findings), [finding(MORE, "deleted")]);
}
