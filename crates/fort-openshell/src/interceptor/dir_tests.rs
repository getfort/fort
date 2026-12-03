//! The socket directory's rules (design/07 §3.10, R39), against real directories: the test user
//! stands in for `fort` and one of its groups for `fort-icp`.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, chown, symlink,
};
use std::path::Path;

use fort_testkit::supervisor::TempDir;

use super::*;

fn id(flag: &str) -> String {
    let out = std::process::Command::new("/usr/bin/id")
        .arg(flag)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn uid() -> u32 {
    id("-u").parse().unwrap()
}

fn primary() -> u32 {
    id("-g").parse().unwrap()
}

/// Every gid the test user belongs to.
fn groups() -> Vec<u32> {
    id("-G")
        .split_whitespace()
        .map(|g| g.parse().unwrap())
        .collect()
}

fn mode_of(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

/// A directory in the user's primary group with exactly `mode`.
fn make(p: &Path, mode: u32) {
    fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    chown(p, None, Some(primary())).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

/// The fixed reason word of a refusal.
fn reason(r: Result<(), InterceptorStartError>) -> &'static str {
    match r {
        Err(InterceptorStartError::SocketDir { reason, .. }) => reason,
        other => panic!("not a SocketDir refusal: {other:?}"),
    }
}

// design/07 §3.10: the group really changes, and group access opens only after it is right.
#[test]
fn icp_dir_missing_is_created_in_the_requested_group_with_0750() {
    let tmp = TempDir::new().unwrap();
    let parent_gid = fs::metadata(tmp.path()).unwrap().gid();
    // Neither the user's primary group nor the parent's (a setgid parent would hand its group to
    // the new directory): so the group has to be set for the directory to end up in it.
    let Some(want) = groups()
        .into_iter()
        .find(|g| *g != primary() && *g != parent_gid)
    else {
        eprintln!("SKIPPED: the test user has no group other than its primary and the parent's");
        return;
    };
    let target = tmp.path().join("icp");
    let (created, grouped) = (Cell::new(false), Cell::new(false));
    let after_create = || {
        let m = fs::metadata(&target).unwrap();
        assert_ne!(
            m.gid(),
            want,
            "the directory must not start in the requested group"
        );
        created.set(true);
    };
    let after_group = || {
        let m = fs::metadata(&target).unwrap();
        assert_eq!(m.gid(), want, "the group is set before the mode opens");
        assert_eq!(mode_of(&target), 0o700, "group access must not be open yet");
        assert_eq!(m.uid(), uid());
        grouped.set(true);
    };
    let hooks = Hooks {
        after_create: &after_create,
        after_group: &after_group,
    };
    prepare_with(&target, want, &hooks).unwrap();
    assert!(created.get() && grouped.get(), "both hooks ran");
    let m = fs::metadata(&target).unwrap();
    assert_eq!((m.uid(), m.gid(), mode_of(&target)), (uid(), want, 0o750));
}

// design/07 §3.10 (always runs, so the one-group case is still checked).
#[test]
fn icp_dir_missing_is_created_0750_in_the_primary_group() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("icp");
    prepare(&target, primary()).unwrap();
    let m = fs::metadata(&target).unwrap();
    assert!(m.is_dir());
    assert_eq!(
        (m.uid(), m.gid(), mode_of(&target)),
        (uid(), primary(), 0o750)
    );
}

#[test]
fn icp_dir_existing_correct_is_accepted_and_left_alone() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path().join("icp");
    make(&d, 0o750);
    let before = fs::metadata(&d).unwrap();
    prepare(&d, primary()).unwrap();
    validate(&d, primary()).unwrap();
    let after = fs::metadata(&d).unwrap();
    assert_eq!(
        (before.ino(), before.mtime(), before.mtime_nsec()),
        (after.ino(), after.mtime(), after.mtime_nsec())
    );
    assert_eq!(mode_of(&d), 0o750);
}

#[test]
fn icp_dir_wrong_mode_is_refused() {
    let tmp = TempDir::new().unwrap();
    for (n, mode) in [0o755, 0o770, 0o751, 0o700].into_iter().enumerate() {
        let d = tmp.path().join(format!("icp{n}"));
        make(&d, mode);
        assert_eq!(reason(prepare(&d, primary())), "mode", "{mode:o}");
        assert_eq!(reason(validate(&d, primary())), "mode", "{mode:o}");
        assert_eq!(mode_of(&d), mode, "the directory is left as found");
    }
}

#[test]
fn icp_dir_wrong_group_is_refused() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path().join("icp");
    make(&d, 0o750);
    let other = primary().wrapping_add(1);
    assert_eq!(reason(prepare(&d, other)), "group");
    let m = fs::metadata(&d).unwrap();
    assert_eq!((m.gid(), mode_of(&d)), (primary(), 0o750), "untouched");
}

#[test]
fn icp_dir_validate_takes_the_expected_gid() {
    let tmp = TempDir::new().unwrap();
    let d = tmp.path().join("icp");
    make(&d, 0o750);
    validate(&d, primary()).unwrap();
    assert_eq!(reason(validate(&d, primary().wrapping_add(1))), "group");
    // A missing directory passes validation and is not created by it.
    let missing = tmp.path().join("absent");
    validate(&missing, primary()).unwrap();
    assert!(!missing.exists());
}

#[test]
fn icp_dir_wrong_owner_is_refused() {
    if uid() == 0 {
        eprintln!("SKIPPED: the tests run as root, which owns `/`");
        return;
    }
    // `/` is a real directory owned by root on Linux and macOS.
    assert_eq!(reason(prepare(Path::new("/"), primary())), "owner");
}

#[test]
fn icp_dir_symlink_file_and_missing_parent_are_refused() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real");
    make(&real, 0o750);
    let link = tmp.path().join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(reason(prepare(&link, primary())), "not_a_directory");
    let file = tmp.path().join("file");
    fs::write(&file, b"x").unwrap();
    assert_eq!(reason(prepare(&file, primary())), "not_a_directory");
    let orphan = tmp.path().join("none").join("icp");
    assert_eq!(reason(prepare(&orphan, primary())), "parent_missing");
    assert!(!tmp.path().join("none").exists(), "no parent is created");
}

#[test]
fn icp_dir_read_error_is_refused() {
    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("file");
    fs::write(&file, b"x").unwrap();
    let under_a_file = file.join("icp");
    assert!(matches!(
        reason(prepare(&under_a_file, primary())),
        "unreadable" | "parent_missing"
    ));
    assert!(!under_a_file.exists());
}

// A step that fails removes what was made: a refused start leaves no 0700 directory behind.
#[test]
fn icp_dir_failed_group_change_removes_the_new_directory() {
    if uid() == 0 {
        eprintln!("SKIPPED: root may give a directory to any group");
        return;
    }
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("icp");
    // A group the user does not belong to: chown fails.
    let foreign = groups().into_iter().max().unwrap() + 1000;
    assert_eq!(reason(prepare(&target, foreign)), "group");
    assert!(
        !target.exists(),
        "a directory the start could not finish is removed"
    );
}
