//! The escape build's pure parts: the marker, the two build commands, the suite's environment,
//! the disposable-machine refusal, and that no packaging path names the escape binary.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    CFG, ENV, MARKER, RECORD, STAGED_NAME, TARGET_DIR, build_on, built_binary, escape_build,
    normal_build, record, remove_private_inputs, staged_sha256, suite_env, wanted,
};
use crate::e2e::host::{self, Env, Place};
use crate::e2e::stage::Staged;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-escape-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn args(command: &Command) -> Vec<OsString> {
    command.get_args().map(OsStr::to_owned).collect()
}

/// What a command does with one environment variable.
#[derive(Debug, PartialEq, Eq)]
enum Var<'a> {
    /// Inherited as it is.
    Untouched,
    /// Removed for the child.
    Removed,
    /// Set to this value.
    Set(&'a OsStr),
}

fn env_of<'a>(command: &'a Command, name: &str) -> Var<'a> {
    match command.get_envs().find(|(k, _)| *k == OsStr::new(name)) {
        None => Var::Untouched,
        Some((_, None)) => Var::Removed,
        Some((_, Some(v))) => Var::Set(v),
    }
}

fn staged(escape: Option<PathBuf>) -> Staged {
    Staged {
        release_dir: PathBuf::from("/run/release"),
        test_binary: PathBuf::from("/t/security-1"),
        tarball: PathBuf::from("/run/gw.tar.gz"),
        images_dir: PathBuf::from("/run/images"),
        registries: Vec::new(),
        rewritten: Vec::new(),
        escape,
        previous: None,
    }
}

#[test]
fn escape_build_only_for_marked_suites() {
    // contract: TRU-003
    let root = scratch("marker");
    let suite = root.join("tests/e2e/demo");
    std::fs::create_dir_all(&suite).unwrap();
    // No marker: no escape build.
    assert!(!wanted(&root, "demo").unwrap());
    // A directory is refused, never read as "no".
    std::fs::create_dir(suite.join(MARKER)).unwrap();
    assert!(wanted(&root, "demo").is_err());
    std::fs::remove_dir(suite.join(MARKER)).unwrap();
    // So is a symlink, even to a regular file.
    std::fs::write(root.join("elsewhere"), "x\n").unwrap();
    std::os::unix::fs::symlink(root.join("elsewhere"), suite.join(MARKER)).unwrap();
    assert!(wanted(&root, "demo").is_err());
    std::fs::remove_file(suite.join(MARKER)).unwrap();
    // A regular file asks for it.
    std::fs::write(suite.join(MARKER), "# escape\n").unwrap();
    assert!(wanted(&root, "demo").unwrap());
    std::fs::remove_dir_all(&root).unwrap();
    // In this checkout only `security` carries the marker.
    let suites = std::fs::read_dir(repo().join("tests/e2e")).unwrap();
    for entry in suites.map(Result::unwrap).filter(|e| e.path().is_dir()) {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert_eq!(
            wanted(&repo(), &name).unwrap(),
            name == "security",
            "{name}"
        );
    }
}

#[test]
fn unmarked_suite_gets_no_escape_env() {
    // contract: TRU-003
    // Unmarked: the variable is removed, so even an inherited value never reaches the suite.
    let mut command = Command::new("suite");
    suite_env(&mut command, &staged(None));
    assert_eq!(env_of(&command, ENV), Var::Removed);
    // Marked: exactly the staged path.
    let path = PathBuf::from("/run/fortd.escape");
    let mut command = Command::new("suite");
    suite_env(&mut command, &staged(Some(path.clone())));
    assert_eq!(env_of(&command, ENV), Var::Set(path.as_os_str()));
}

#[test]
fn escape_build_uses_its_own_target_dir_and_the_cfg() {
    // contract: TRU-003
    let root = Path::new("/checkout");
    let command = escape_build(root);
    let got = args(&command);
    let at = got.iter().position(|a| a == "--target-dir").unwrap();
    assert_eq!(
        got.get(at + 1).map(PathBuf::from),
        Some(root.join("target/e2e-escape"))
    );
    assert_eq!(TARGET_DIR, "target/e2e-escape");
    // `fortd` alone, in release: `fort` is never built with the cfg.
    let words: Vec<_> = got.iter().map(|a| a.to_string_lossy()).collect();
    assert_eq!(
        words.get(..4).unwrap(),
        ["build", "--release", "-p", "fortd"]
    );
    assert!(!words.iter().any(|w| w == "fort"));
    assert_eq!(
        env_of(&command, "RUSTFLAGS"),
        Var::Set(OsStr::new("--cfg test_probe_escape"))
    );
    assert_eq!(CFG, "--cfg test_probe_escape");
    assert_eq!(env_of(&command, "CARGO_ENCODED_RUSTFLAGS"), Var::Removed);
    // The escape binary is never the normal one, and is staged under its own name.
    let built = built_binary(root);
    assert_eq!(built, root.join("target/e2e-escape/release/fortd"));
    assert_ne!(built, root.join("target/release/fortd"));
    assert_eq!(STAGED_NAME, "fortd.escape");
}

#[test]
fn normal_build_never_has_the_escape_cfg() {
    // contract: TRU-003
    let root = Path::new("/checkout");
    let command = normal_build(root, Vec::new()).unwrap();
    let words: Vec<_> = args(&command)
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(words, ["build", "--release", "-p", "fort", "-p", "fortd"]);
    // No rustflags and no target directory of its own: the default `target/release/fortd`.
    assert_eq!(command.get_envs().count(), 0);
    assert!(!words.iter().any(|w| w.starts_with("--target-dir")));
    // An inherited cfg is refused, in any rustflags variable cargo reads.
    let with = |name: &str, value: &str| vec![(OsString::from(name), OsString::from(value))];
    for (name, value) in [
        ("RUSTFLAGS", "--cfg test_probe_escape"),
        ("CARGO_ENCODED_RUSTFLAGS", "--cfg\x1ftest_probe_escape"),
        ("CARGO_BUILD_RUSTFLAGS", "--cfg=test_probe_escape"),
    ] {
        assert!(normal_build(root, with(name, value)).is_err(), "{name}");
    }
    // Other rustflags are left alone.
    assert!(normal_build(root, with("RUSTFLAGS", "-D warnings")).is_ok());
    // Nor does the checkout's cargo config set it.
    let config = std::fs::read_to_string(repo().join(".cargo/config.toml")).unwrap_or_default();
    assert!(!config.contains("test_probe_escape"));
}

#[test]
fn escape_never_reaches_packaging() {
    // contract: TRU-003
    for dir in ["xtask/src/release", ".github/workflows"] {
        let files = crate::fsutil::files(&repo(), dir, &[]).unwrap();
        assert!(!files.is_empty(), "{dir} has no files to check");
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            for word in ["e2e-escape", "fortd.escape"] {
                assert!(!text.contains(word), "{} names {word}", file.display());
            }
        }
    }
}

#[test]
fn escape_build_refuses_outside_a_disposable_machine() {
    // contract: TRU-003
    let run = scratch("refuse");
    // A developer's machine (no runner, no marker) is not disposable.
    let place = host::place(&Env::default());
    assert_eq!(place, Place::Vm);
    let err = build_on(place, &run.join("no-checkout"), &run).unwrap_err();
    assert!(err.to_string().contains("disposable machine"), "{err}");
    // Refused before anything ran: nothing was staged.
    assert!(!run.join(STAGED_NAME).exists());
    std::fs::remove_dir_all(&run).unwrap();
}

#[test]
fn the_private_inputs_leave_the_run_before_its_artefacts() {
    let run = scratch("private");
    std::fs::create_dir_all(run.join(fort_e2e::PRIVATE_DIR)).unwrap();
    std::fs::write(run.join(fort_e2e::PRIVATE_DIR).join("token"), "secret").unwrap();
    std::fs::write(run.join(STAGED_NAME), "escape fortd").unwrap();
    record(&run, &run.join(STAGED_NAME)).unwrap();
    std::fs::write(run.join("summary.json"), "{}").unwrap();
    remove_private_inputs(&run);
    assert!(!run.join(fort_e2e::PRIVATE_DIR).exists());
    assert!(!run.join(STAGED_NAME).exists());
    // The artefacts stay, the escape binary's sha256 record among them (the release gate reads
    // it after the suite), and a second call (nothing left) is fine.
    assert!(run.join("summary.json").exists());
    let sha = crate::release::sums::sha256_hex(b"escape fortd");
    assert_eq!(staged_sha256(&run).unwrap(), Some(sha));
    remove_private_inputs(&run);
    let _ = std::fs::remove_dir_all(&run);
}

#[test]
fn the_staged_sha256_is_read_from_its_record() {
    // contract: TRU-003
    let run = scratch("record");
    // Absent: the run staged no escape binary.
    assert_eq!(staged_sha256(&run).unwrap(), None);
    // Present: the sha256 of the binary as staged, written whole (no temporary file left).
    std::fs::write(run.join(STAGED_NAME), "escape fortd").unwrap();
    record(&run, &run.join(STAGED_NAME)).unwrap();
    let sha = crate::release::sums::sha256_hex(b"escape fortd");
    assert_eq!(
        std::fs::read_to_string(run.join(RECORD)).unwrap(),
        format!("{sha}\n")
    );
    assert!(!run.join(format!("{RECORD}.tmp")).exists());
    assert_eq!(staged_sha256(&run).unwrap(), Some(sha.clone()));
    // Malformed: anything but one lowercase 64-hex line is an error, never `None` (ENF-011).
    let upper = sha.to_uppercase();
    let (short, two) = (&sha[1..], format!("{sha}\n{sha}\n"));
    for bad in [
        "",
        "\n",
        short,
        &upper,
        &format!("{sha} \n"),
        &format!(" {sha}"),
        &two,
    ] {
        std::fs::write(run.join(RECORD), bad).unwrap();
        assert!(staged_sha256(&run).is_err(), "{bad:?}");
    }
    // Unreadable: a directory where the record should be is an error too.
    std::fs::remove_file(run.join(RECORD)).unwrap();
    std::fs::create_dir(run.join(RECORD)).unwrap();
    assert!(staged_sha256(&run).is_err());
    let _ = std::fs::remove_dir_all(&run);
}
