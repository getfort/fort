//! Reuse an already-built checker and test helper against different source worktrees.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::hash::Hasher;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn binary() -> PathBuf {
    std::env::var_os("CARGO_BIN_EXE_xtask")
        .or_else(|| std::env::var_os("NEXTEST_BIN_EXE_xtask"))
        .map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_xtask")), PathBuf::from)
}

fn run(cwd: &Path, hint: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(binary());
    cmd.current_dir(cwd)
        .args(args)
        .env_remove("CARGO_MANIFEST_DIR")
        .env_remove("CARGO_MANIFEST_PATH");
    if let Some(hint) = hint {
        cmd.env("CARGO_MANIFEST_DIR", hint);
    }
    cmd.output().unwrap()
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn worktrees(name: &str) -> (PathBuf, PathBuf) {
    let base = common::scratch(name);
    let a = base.join("a");
    let b = base.join("b");
    common::write(&a, "Cargo.toml", "[workspace]\nmembers=[\"xtask\"]\n");
    common::write(
        &a,
        "xtask/Cargo.toml",
        "[package]\nname=\"xtask\"\nversion=\"0.0.0\"\n",
    );
    common::write(&a, "crates/.keep", "");
    common::write(&a, "bins/.keep", "");
    common::write(&a, "docs/CONTRACTS.md", "# Fort contracts\n");
    common::write(&a, "xtask/tests/fixtures/root-marker.txt", "a");
    git(&a, &["init", "-q"]);
    git(&a, &["add", "."]);
    git(
        &a,
        &[
            "-c",
            "user.name=xtask-test",
            "-c",
            "user.email=xtask-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "fixture",
        ],
    );
    git(
        &a,
        &[
            "worktree",
            "add",
            "--detach",
            "-q",
            b.to_str().unwrap(),
            "HEAD",
        ],
    );
    (a, b)
}

fn violation(root: &Path, name: &str) {
    common::write(
        root,
        &format!("crates/example/src/{name}.rs"),
        &"const _: () = ();\n".repeat(501),
    );
}

fn artifact_hash() -> u64 {
    let mut file = fs::File::open(binary()).unwrap();
    let mut hash = std::hash::DefaultHasher::new();
    let mut buffer = vec![0; 65536];
    loop {
        let size = file.read(&mut buffer).unwrap();
        if size == 0 {
            return hash.finish();
        }
        hash.write(&buffer[..size]);
    }
}

#[test]
fn arc_008_cached_xtask_checks_second_worktree() {
    // contract: ARC-008 (a cached checker must enforce size in the selected source tree)
    let (a, b) = worktrees("root-reused-checker");
    let artifact = artifact_hash();
    assert!(run(&a, None, &["check-size"]).status.success());
    violation(&b, "second_root_only");
    let out = run(&b, None, &["check-size"]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("ARC-008") && stderr.contains("second_root_only.rs"),
        "{stderr}"
    );
    fs::remove_file(b.join("crates/example/src/second_root_only.rs")).unwrap();
    violation(&a, "first_root_only");
    assert!(run(&b, None, &["check-size"]).status.success());
    assert_eq!(artifact_hash(), artifact, "the test must reuse one binary");
}

#[test]
fn root_runtime_hint_preserves_manifest_selection() {
    let (a, b) = worktrees("root-selected-manifest");
    violation(&b, "manifest_selected_b");
    let out = run(&a, Some(&b.join("xtask")), &["check-size"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("manifest_selected_b.rs"));
}

#[test]
fn root_direct_nested_and_symlink_paths() {
    let (a, _) = worktrees("root-nested-cli");
    fs::create_dir_all(a.join("crates/example/src")).unwrap();
    let link = a.with_file_name("linked-a");
    std::os::unix::fs::symlink(&a, &link).unwrap();
    for cwd in [&a, &a.join("xtask"), &a.join("crates/example/src"), &link] {
        let out = run(cwd, None, &["check-size", "check-size"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stderr)
                .matches("xtask check-size: ok")
                .count(),
            2
        );
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .contains(fs::canonicalize(&a).unwrap().to_str().unwrap())
        );
    }
}

#[test]
fn root_invalid_selection_never_runs_checks() {
    let (a, _) = worktrees("root-invalid-cli");
    let out = run(
        &a,
        Some(Path::new("missing-relative-hint")),
        &["check-size"],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("repository root"), "{stderr}");
    assert!(!stderr.contains("xtask check-size: ok"), "{stderr}");
}

#[test]
fn root_help_and_argument_errors_need_no_workspace() {
    struct OutsideWorkspace(PathBuf);
    impl Drop for OutsideWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "fort-xtask-no-workspace-{}-{unique}",
        std::process::id()
    ));
    fs::create_dir(&path).unwrap();
    let outside = OutsideWorkspace(fs::canonicalize(path).unwrap());
    let workspace = fs::canonicalize(common::repo_root()).unwrap();
    assert!(
        !outside.0.starts_with(workspace),
        "fixture must be outside the actual workspace"
    );
    assert!(
        outside
            .0
            .ancestors()
            .all(|p| !p.join("Cargo.toml").exists()),
        "fixture must have no enclosing Cargo workspace"
    );
    assert!(run(&outside.0, None, &["--help"]).status.success());
    assert_eq!(
        run(&outside.0, None, &["unknown-command"]).status.code(),
        Some(2)
    );
    let out = run(&outside.0, None, &["check-size"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("repository root"));
}

#[test]
fn root_helpers_follow_runtime_workspace_and_fixtures() {
    let (a, b) = worktrees("root-reused-fixtures");
    common::write(&b, "xtask/tests/fixtures/root-marker.txt", "b");
    for (root, expected) in [(&a, "a"), (&b, "b")] {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "root_helper_child_probe", "--nocapture"])
            .current_dir(root)
            .env("CARGO_MANIFEST_DIR", root.join("xtask"))
            .env("FORT_XTASK_FIXTURE_PROBE", expected)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
    }
}

#[test]
fn root_helper_child_probe() {
    let Ok(expected) = std::env::var("FORT_XTASK_FIXTURE_PROBE") else {
        return;
    };
    let root = common::repo_root();
    assert_eq!(root.join("xtask/tests/fixtures"), common::fixtures());
    assert_eq!(
        fs::read_to_string(common::fixtures().join("root-marker.txt")).unwrap(),
        expected
    );
}

#[test]
fn rooted_vector_child_uses_selected_workspace() {
    use std::os::unix::fs::PermissionsExt;
    let (a, b) = worktrees("root-vector-child");
    let stub = a.with_file_name("cargo-stub");
    let log = a.with_file_name("cargo-cwd.txt");
    fs::write(&stub, "#!/bin/sh\npwd > \"$FORT_XTASK_VECTOR_LOG\"\nprintf '%s\\n' \"$@\" >> \"$FORT_XTASK_VECTOR_LOG\"\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(binary())
        .arg("vectors")
        .current_dir(&a)
        .env("CARGO_MANIFEST_DIR", b.join("xtask"))
        .env("CARGO", &stub)
        .env("FORT_XTASK_VECTOR_LOG", &log)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let observed = fs::read_to_string(log).unwrap();
    assert_eq!(
        observed.lines().next(),
        fs::canonicalize(&b).unwrap().to_str()
    );
    assert!(observed.contains("--locked\n-p\nfort-warden-inspect\n--lib\n--\n_vectors\n"));
}

#[test]
fn root_inconsistent_package_ownership_refuses_before_dispatch() {
    let (a, b) = worktrees("root-package-owner-cli");
    for ownership in [
        format!("workspace={:?}\n", b.to_str().unwrap()),
        "[workspace]\n".to_owned(),
        "workspace=42\n".to_owned(),
    ] {
        common::write(
            &a,
            "xtask/Cargo.toml",
            &format!("[package]\nname='xtask'\nversion='0.0.0'\n{ownership}"),
        );
        for hint in [None, Some(a.join("xtask"))] {
            let out = run(&a, hint.as_deref(), &["check-size", "check-size"]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{stderr}");
            assert!(stderr.contains("repository root"), "{stderr}");
            assert!(!stderr.contains("xtask check-size: ok"), "{stderr}");
        }
    }
    common::write(
        &a,
        "xtask/Cargo.toml",
        "[package]\nname='xtask'\nversion='0.0.0'\nworkspace='..'\n",
    );
    let out = run(&b, Some(&a.join("xtask")), &["check-size"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(fs::canonicalize(a).unwrap().to_str().unwrap())
    );
}
