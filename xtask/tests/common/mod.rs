//! Test helpers: fixture paths, scratch directories, and the workspace fixtures of
//! `tests/fixtures/deps/*.toml` turned into real Cargo workspaces.

#![allow(dead_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use toml::{Table, Value};
use xtask::report::Finding;

/// `xtask/tests/fixtures`.
pub fn fixtures() -> PathBuf {
    repo_root().join("xtask/tests/fixtures")
}

/// The repository root.
pub fn repo_root() -> PathBuf {
    xtask::root::current().expect("the test invocation must select a Fort workspace")
}

/// An empty scratch directory unique to `name`.
pub fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("xtask-tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes `text` to `root/rel`, creating directories.
pub fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Copies a directory tree.
pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Findings as sorted display strings.
pub fn strings(findings: &[Finding]) -> Vec<String> {
    let mut out: Vec<String> = findings.iter().map(ToString::to_string).collect();
    out.sort();
    out
}

/// A materialised `tests/fixtures/deps/<name>.toml`: the workspace root and the expected
/// findings.
pub struct DepsFixture {
    pub root: PathBuf,
    pub expect: Vec<String>,
}

/// Builds the workspace a deps fixture describes. Format:
///
/// ```toml
/// expect = ["ARC-017: …"]
/// [crates.<name>]            # a member under crates/<name>
/// package = "…"              # appended to its [package] table
/// manifest = "…"             # appended to its Cargo.toml
/// workspace_dep = "{ … }"    # its [workspace.dependencies] entry (default: the path)
/// lints = false              # omit `[lints] workspace = true`
/// [vendor.<name>]            # a path crate outside the workspace standing in for an
/// manifest = "…"             # external one (it also yields its ARC-005 path finding)
/// ```
pub fn deps_fixture(name: &str) -> DepsFixture {
    deps_fixture_in(name, &format!("deps-{name}"))
}

/// [`deps_fixture`] in the scratch directory `dir` (tests sharing a fixture run in parallel).
pub fn deps_fixture_in(name: &str, dir: &str) -> DepsFixture {
    let text = fs::read_to_string(fixtures().join("deps").join(format!("{name}.toml"))).unwrap();
    let spec: Table = text.parse().unwrap();
    let base = scratch(dir);
    let root = base.join("ws");
    let table = |key: &str| {
        spec.get(key)
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default()
    };
    let field = |body: &Value, key: &str| {
        body.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let mut ws_deps = String::new();
    for (krate, body) in &table("crates") {
        let entry = field(body, "workspace_dep");
        let entry = if entry.is_empty() {
            format!("{{ path = \"crates/{krate}\" }}")
        } else {
            entry
        };
        let _ = writeln!(ws_deps, "{krate} = {entry}");
        let lints = body.get("lints").and_then(Value::as_bool).unwrap_or(true);
        let lints = if lints {
            "[lints]\nworkspace = true\n"
        } else {
            ""
        };
        let manifest = format!(
            "[package]\nname = \"{krate}\"\nversion.workspace = true\nedition.workspace = true\n{}\n\n{lints}\n{}\n",
            field(body, "package"),
            field(body, "manifest")
        );
        write(&root, &format!("crates/{krate}/Cargo.toml"), &manifest);
        write(&root, &format!("crates/{krate}/src/lib.rs"), "");
    }
    let mut vendored = Vec::new();
    for (krate, body) in &table("vendor") {
        let _ = writeln!(ws_deps, "{krate} = {{ path = \"../vendor/{krate}\" }}");
        vendored.push(format!("ARC-005: Cargo.toml: [workspace.dependencies] `{krate}` is a path to `../vendor/{krate}`, which is not a workspace member (external crates come from crates.io)"));
        let manifest = format!(
            "[package]\nname = \"{krate}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n{}\n",
            field(body, "manifest")
        );
        write(&base, &format!("vendor/{krate}/Cargo.toml"), &manifest);
        write(&base, &format!("vendor/{krate}/src/lib.rs"), "");
    }
    let root_manifest = format!(
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n\n[workspace.package]\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace.dependencies]\n{ws_deps}\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n"
    );
    write(&root, "Cargo.toml", &root_manifest);
    let expect = spec
        .get("expect")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut expect: Vec<String> = expect;
    expect.extend(vendored);
    expect.sort();
    DepsFixture { root, expect }
}
