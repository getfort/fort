//! A delivery is durable or it is an error (AUTH-015): the scripts that write the invoking user's
//! files flush each file, each directory they use and the parent of each, and a failed flush
//! fails the script. `sync` is replaced by a shell function that logs its operands and fails on
//! one chosen flush; the `--help` probe is never counted. `has_file_operand` is what the probe
//! sees: GNU and `BusyBox` `sync` list `FILE`, the macOS one has no usage at all.

use std::path::{Path, PathBuf};

use super::super::{PREPARE_DIR, WRITE};
use crate::tokens::tests::tmp_dir;

/// What one run of a script did.
struct Run {
    ok: bool,
    /// The operands of every counted flush, in order (empty for a full `sync`).
    flushed: Vec<String>,
}

fn run(script: &str, args: &[&Path], fail_at: u32, has_file_operand: bool) -> Run {
    let log = tmp_dir("flushlog").join("log");
    let usage = if has_file_operand {
        "echo 'Usage: sync [FILE]...'"
    } else {
        ":"
    };
    let prelude = format!(
        r#"sync() {{ case "${{1:-}}" in --help) {usage}; return 0;; esac
  echo "${{2:-}}" >> "$LOG"; n=$(wc -l < "$LOG"); [ "$n" -ne "$FAIL_AT" ]; }}
"#
    );
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("{prelude}{script}"), "t"])
        .args(args)
        .env("LOG", &log)
        .env("FAIL_AT", fail_at.to_string())
        .stdin(std::process::Stdio::null())
        .status()
        .unwrap();
    let flushed = std::fs::read_to_string(&log)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect();
    Run {
        ok: status.success(),
        flushed,
    }
}

fn write(fail_at: u32, has_file_operand: bool) -> (Run, PathBuf) {
    let dir = tmp_dir("write");
    let file = dir.join("out.json");
    (run(WRITE, &[&dir, &file], fail_at, has_file_operand), file)
}

#[test]
fn auth_015_failed_flush_fails_the_write_and_never_reports_it_durable() {
    // contract: AUTH-015 (the delivery is not durable, so `deliver` returns an error and the
    // caller never finalises the password; see `fort-cli` `auth_015_failed_write_is_never_finalised`)
    for operand in [true, false] {
        // No failure: the write succeeds and the file is in place.
        let (ok, file) = write(0, operand);
        assert!(ok.ok && file.exists(), "operand={operand}");
        // The file's flush fails (first): refused, and nothing is left under the final name.
        let (st, file) = write(1, operand);
        assert!(!st.ok, "file flush must fail the write (operand={operand})");
        assert!(!file.exists(), "operand={operand}");
        // The directory's flush fails (second): still an error, never a quiet success.
        let (st, _) = write(2, operand);
        assert!(!st.ok, "directory flush must fail (operand={operand})");
    }
}

#[test]
fn auth_015_every_directory_and_its_parent_is_flushed_new_or_not_and_a_failure_fails() {
    // contract: AUTH-015 (a flushed directory does not make its own entry in its parent durable,
    // and a retry finds the directory already there)
    let root = tmp_dir("dirs");
    let (a, b) = (root.join("a"), root.join("a").join("b"));
    let target = b.join("local-accounts");
    // `a`, `a/b` and `a/b/local-accounts` are all new: each one and its parent are flushed, the
    // existing `root` (the parent of `a`) included.
    let done = run(PREPARE_DIR, &[&target], 0, true);
    assert!(done.ok && target.is_dir());
    for flushed in [&root, &a, &b, &target] {
        let want = flushed.to_string_lossy();
        assert!(
            done.flushed.iter().any(|f| *f == want),
            "{want} was not flushed: {:?}",
            done.flushed
        );
    }
    // Every one of those flushes is a place the script can fail, and it does: an error, never a
    // quiet success, so the caller never goes on to finalise a delivery whose path is not durable.
    let count = u32::try_from(done.flushed.len()).unwrap();
    assert!(count >= 6, "{count} flushes for three new directories");
    for fail_at in 1..=count {
        let again = tmp_dir("dirs-fail").join("x").join("y").join("z");
        let run = run(PREPARE_DIR, &[&again], fail_at, true);
        assert!(
            !run.ok,
            "flush {fail_at} of {count} failed but the script succeeded"
        );
    }
    // A failure at the flush of the new directory's parent leaves the directory behind; the retry
    // finds it, and still flushes it, that parent and every ancestor before it succeeds.
    let retry = tmp_dir("retry").join("accounts");
    let parent = retry.parent().unwrap().to_string_lossy().into_owned();
    let first = run(PREPARE_DIR, &[&retry], 2, true);
    assert!(!first.ok && retry.is_dir(), "the parent's flush failed");
    let second = run(PREPARE_DIR, &[&retry], 0, true);
    assert!(second.ok, "the retry succeeds");
    assert!(
        second.flushed.contains(&parent),
        "the retry flushed the parent {parent}: {:?}",
        second.flushed
    );
    // An existing directory is flushed too, every time.
    let existing = run(PREPARE_DIR, &[&target], 0, true);
    assert!(
        existing.ok && existing.flushed.len() >= 2,
        "{:?}",
        existing.flushed
    );
}
