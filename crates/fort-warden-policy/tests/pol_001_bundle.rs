//! POL-001 over real directories: the golden hash of `vectors/bundle/basic` and the inputs that
//! must not change it (design/01 §7.1, T-POL-001-a…d, f).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use fort_warden_policy::{BundleSource, DiagCode, bundle_hash, canonical_bundle};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/bundle")
}

fn basic() -> PathBuf {
    vectors().join("basic")
}

fn golden() -> String {
    fs::read_to_string(vectors().join("basic.sha256"))
        .unwrap()
        .trim()
        .to_owned()
}

fn hash(dir: &Path) -> String {
    bundle_hash(&BundleSource::Dir(dir.to_path_buf()))
        .unwrap()
        .prefixed()
}

fn codes(dir: &Path) -> Vec<DiagCode> {
    canonical_bundle(&BundleSource::Dir(dir.to_path_buf()))
        .unwrap_err()
        .into_iter()
        .map(|d| d.code)
        .collect()
}

/// A fresh scratch directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pol_001_{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// The files of `basic`, relative paths sorted.
fn basic_files() -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_str().unwrap();
                out.push((rel.replace('\\', "/"), fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(&basic(), &basic(), &mut out);
    out.sort();
    out
}

/// Writes `files` under `dir` in the given order.
fn write_all(dir: &Path, files: &[(String, Vec<u8>)]) {
    for (rel, data) in files {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
}

#[test]
fn pol_001_a_basic_matches_the_golden_hash() {
    // contract: POL-001 (T-POL-001-a; T-POL-001-f: CI runs it on Linux x86_64 and arm64; no CI
    // job runs macOS yet, so a macOS difference shows only on a developer machine)
    let b = canonical_bundle(&BundleSource::Dir(basic())).unwrap();
    assert_eq!(b.hash.prefixed(), golden());
    assert_eq!(b.files.len(), 6);
    assert_eq!(b.tar.len() % 512, 0);
    // The canonical tar is itself an accepted source with the same hash.
    let again = canonical_bundle(&BundleSource::Tar(b.tar.clone())).unwrap();
    assert_eq!(again.hash, b.hash);
}

#[test]
fn pol_001_b_line_endings_bom_and_final_newline_do_not_matter() {
    // contract: POL-001 (T-POL-001-b)
    let dir = scratch("b");
    let files: Vec<(String, Vec<u8>)> = basic_files()
        .into_iter()
        .enumerate()
        .map(|(i, (rel, data))| {
            let text = String::from_utf8(data).unwrap();
            let text = match i % 3 {
                0 => format!("\u{feff}{}", text.replace('\n', "\r\n")),
                1 => text.trim_end_matches('\n').replace('\n', "\r"),
                _ => text.trim_end_matches('\n').to_owned(),
            };
            (rel, text.into_bytes())
        })
        .collect();
    write_all(&dir, &files);
    assert_eq!(hash(&dir), golden());
}

#[test]
fn pol_001_c_order_times_modes_and_ignored_files_do_not_matter() {
    // contract: POL-001 (T-POL-001-c; owners are not changed here: that needs root)
    let dir = scratch("c");
    let mut files = basic_files();
    files.reverse();
    write_all(&dir, &files);
    let extra: Vec<(String, Vec<u8>)> = [
        ".git/HEAD",
        ".git/objects/ab/cdef",
        ".github/workflows/ci.yml",
        "README.md",
        "LICENSE",
        "docs/notes.yaml",
        "projects/sre/README.md",
        "projects/sre/agents/.draft.yaml",
    ]
    .iter()
    .map(|p| ((*p).to_owned(), b"ignored\r\n".to_vec()))
    .collect();
    write_all(&dir, &extra);
    for (i, (rel, _)) in files.iter().enumerate() {
        let file = fs::File::options().write(true).open(dir.join(rel)).unwrap();
        let secs = 1_000_000_000 + 7_919 * u64::try_from(i).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if i % 2 == 0 { 0o600 } else { 0o755 };
            fs::set_permissions(dir.join(rel), fs::Permissions::from_mode(mode)).unwrap();
        }
    }
    assert_eq!(hash(&dir), golden());
}

#[test]
fn pol_001_d_a_comment_change_changes_the_bundle_hash() {
    // contract: POL-001 (T-POL-001-d, bundle half: the same-`ir_hash` half needs the compiler,
    // M02c/M02d)
    let dir = scratch("d");
    let files: Vec<(String, Vec<u8>)> = basic_files()
        .into_iter()
        .map(|(rel, mut data)| {
            if rel == "fort.yaml" {
                data.extend_from_slice(b"# a comment\n");
            }
            (rel, data)
        })
        .collect();
    write_all(&dir, &files);
    assert_ne!(hash(&dir), golden());
}

#[test]
fn pol_001_links_and_special_files_are_refused() {
    // contract: POL-001 (E0302: symlinks, hard links, FIFOs)
    #[cfg(unix)]
    {
        let dir = scratch("symlink");
        write_all(&dir, &basic_files());
        std::os::unix::fs::symlink(
            dir.join("fort.yaml"),
            dir.join("projects/sre/agents/b.yaml"),
        )
        .unwrap();
        assert_eq!(codes(&dir), [DiagCode::E0302]);
        fs::rename(dir.join("fort.yaml"), dir.join("real.yaml")).unwrap();
        std::os::unix::fs::symlink("real.yaml", dir.join("fort.yaml")).unwrap();
        fs::remove_file(dir.join("projects/sre/agents/b.yaml")).unwrap();
        assert_eq!(codes(&dir), [DiagCode::E0302, DiagCode::E0301]);

        let dir = scratch("hardlink");
        write_all(&dir, &basic_files());
        fs::hard_link(
            dir.join("fort.yaml"),
            dir.join("projects/sre/agents/b.yaml"),
        )
        .unwrap();
        assert_eq!(codes(&dir), [DiagCode::E0302, DiagCode::E0302]);

        let dir = scratch("fifo");
        write_all(&dir, &basic_files());
        let fifo = dir.join("projects/sre/agents/b.yaml");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|s| s.success()) {
            assert_eq!(codes(&dir), [DiagCode::E0302]);
        }

        let dir = scratch("ignored_symlink");
        write_all(&dir, &basic_files());
        std::os::unix::fs::symlink("/etc", dir.join(".git")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("README.md")).unwrap();
        assert_eq!(hash(&dir), golden());
    }
}

#[test]
fn pol_001_missing_or_unreadable_root_is_refused() {
    // contract: POL-001
    let dir = scratch("missing");
    assert_eq!(codes(&dir.join("nope")), [DiagCode::E0303]);
    fs::write(dir.join("file"), b"x").unwrap();
    assert_eq!(codes(&dir.join("file")), [DiagCode::E0303]);
    assert_eq!(codes(&dir), [DiagCode::E0301, DiagCode::E0303]);
}

#[test]
fn pol_001_every_project_directory_needs_project_yaml() {
    // contract: POL-001 (E0303: a project directory that is empty or holds only ignored files
    // is still checked, not skipped)
    let dir = scratch("empty_project");
    write_all(&dir, &basic_files());
    fs::create_dir_all(dir.join("projects/demo")).unwrap();
    let missing = canonical_bundle(&BundleSource::Dir(dir.clone())).unwrap_err();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].code, DiagCode::E0303);
    assert_eq!(
        missing[0]
            .file
            .as_ref()
            .map(fort_warden_policy::ir::RepoPath::as_str),
        Some("projects/demo/project.yaml")
    );
    fs::write(dir.join("projects/demo/README.md"), b"notes\n").unwrap();
    assert_eq!(codes(&dir), [DiagCode::E0303]);
    fs::write(dir.join("projects/demo/project.yaml"), b"kind: Project\n").unwrap();
    assert!(canonical_bundle(&BundleSource::Dir(dir.clone())).is_ok());
    // A dot-directory is ignored, not a project.
    fs::create_dir_all(dir.join("projects/.draft")).unwrap();
    assert!(canonical_bundle(&BundleSource::Dir(dir)).is_ok());
}

#[test]
fn pol_001_oversized_file_is_refused_unread() {
    // contract: POL-001 (E0106 before reading)
    let dir = scratch("oversized");
    write_all(&dir, &basic_files());
    let big = fs::File::create(dir.join("projects/sre/agents/big.yaml")).unwrap();
    big.set_len(1 << 30).unwrap();
    assert_eq!(codes(&dir), [DiagCode::E0106]);
}
