//! The synthetic forward chain for the `ops` suite (M18c, #216 `M18c 1a 2a`): before the guard,
//! a scratch copy of `HEAD` gains k no-op migrations per database (k = 1 … `steps` from
//! `tests/e2e/fixtures/releases/synthetic.toml`), and each release is built with the same
//! `cargo build --release -p fort -p fortd` as the binaries under test into
//! `<run>/synthetic/<k>/`. `images.json` gets `synthetic_releases` (a bool, as M20a's
//! `release e2e-result` reads it) and `synthetic_builds` (`k`, the two schema versions, fortd's
//! sha256). The manifest and `crates/fort-store/migrations/**` are never touched: the no-op
//! migrations exist only in the scratch copy.

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

use super::stage::e2e;
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The suite that may run synthetic releases (decision 2).
pub const SUITE: &str = "ops";
const CHAIN: &str = "tests/e2e/fixtures/releases/synthetic.toml";

/// The no-op migration of step `j` after the last shipped version `last`: its file name and SQL.
pub fn noop_migration(last: u64, j: u64) -> (String, String) {
    (
        format!("{:04}_e2e_noop_{j}.sql", last + j),
        format!("CREATE TABLE e2e_noop_{j} (x INTEGER);\n"),
    )
}

/// The highest version among `NNNN_*.sql` file names.
pub fn last_version<'a>(names: impl IntoIterator<Item = &'a str>) -> u64 {
    names
        .into_iter()
        .filter(|n| {
            Path::new(n)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("sql"))
        })
        .filter_map(|n| n.split('_').next()?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
}

/// `steps` in `synthetic.toml`.
pub fn steps(chain_toml: &str) -> Result<u64> {
    let table: toml::Table = chain_toml
        .parse()
        .map_err(|e: toml::de::Error| e2e(format!("{CHAIN}: {e}")))?;
    let n = table
        .get("steps")
        .and_then(toml::Value::as_integer)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| (1..=20).contains(n))
        .ok_or_else(|| e2e(format!("{CHAIN}: `steps` must be 1–20")))?;
    Ok(n)
}

/// `images.json` with the synthetic fields set.
pub fn mark(images_json: &str, builds: &[Value]) -> Result<String> {
    let mut doc: Value =
        serde_json::from_str(images_json).map_err(|e| e2e(format!("images.json: {e}")))?;
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| e2e("images.json is not an object"))?;
    obj.insert("synthetic_releases".to_owned(), (!builds.is_empty()).into());
    obj.insert("synthetic_builds".to_owned(), Value::Array(builds.to_vec()));
    serde_json::to_string_pretty(&doc).map_err(|e| e2e(format!("images.json: {e}")))
}

fn names(dir: &Path) -> Result<Vec<String>> {
    Ok(std::fs::read_dir(dir)
        .map_err(XtaskError::io(dir))?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect())
}

fn sha256(path: &Path) -> Result<String> {
    let out = cmd::stdout(Command::new("sha256sum").arg(path))?;
    Ok(out.split_whitespace().next().unwrap_or_default().to_owned())
}

/// Builds the chain for `suite` (only [`SUITE`]) and marks `images.json`; any other suite gets
/// `synthetic_releases: false`.
pub fn stage(root: &Path, run_dir: &Path, suite: &str) -> Result<()> {
    let images = run_dir.join("images.json");
    let text = std::fs::read_to_string(&images).map_err(XtaskError::io(&images))?;
    let builds = if suite == SUITE {
        build(root, run_dir)?
    } else {
        Vec::new()
    };
    std::fs::write(&images, mark(&text, &builds)?).map_err(XtaskError::io(&images))
}

/// Copies the source tree as it was staged into `src`. The runner VM receives the checkout through
/// `git archive`, so it has no `.git`, and a nested `git archive` would fail. Build outputs (and so
/// the run folder, under `target/e2e/`) and `node_modules` are left out.
fn copy_source(root: &Path, src: &Path) -> Result<()> {
    let copy = format!(
        "tar -C '{}' --exclude=./.git --exclude=./target --exclude='*/node_modules' -cf - . | tar -x -C '{}'",
        root.display(),
        src.display()
    );
    cmd::stdout(Command::new("bash").args(["-o", "pipefail", "-c", &copy]))?;
    Ok(())
}

/// A scratch folder for the synthetic builds, removed when dropped (also when a build fails). It
/// is under `target/` but not under `target/e2e/`: the run folder is uploaded and tarred whole,
/// and a copy of the source with its build output has no place in it. Not `/tmp`, which on the
/// runners may be memory.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(root: &Path) -> Result<Self> {
        let dir = root
            .join("target")
            .join(format!("synthetic-scratch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(XtaskError::io(&dir))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build(root: &Path, run_dir: &Path) -> Result<Vec<Value>> {
    let chain = root.join(CHAIN);
    let n = steps(&std::fs::read_to_string(&chain).map_err(XtaskError::io(&chain))?)?;
    let scratch = Scratch::new(root)?;
    let src = scratch.0.join("src");
    std::fs::create_dir_all(&src).map_err(XtaskError::io(&src))?;
    copy_source(root, &src)?;
    let migrations = src.join("crates/fort-store/migrations");
    let (state, ledger) = (migrations.join("state"), migrations.join("ledger"));
    let last = |d: &Path| names(d).map(|n| last_version(n.iter().map(String::as_str)));
    let (state_last, ledger_last) = (last(&state)?, last(&ledger)?);
    let target = scratch.0.join("target");
    let mut builds = Vec::new();
    for k in 1..=n {
        for dir in [(&state, state_last), (&ledger, ledger_last)] {
            let (name, sql) = noop_migration(dir.1, k);
            let path = dir.0.join(name);
            std::fs::write(&path, sql).map_err(XtaskError::io(&path))?;
        }
        let built = cmd::status(
            cmd::cargo()
                .current_dir(&src)
                .env("CARGO_TARGET_DIR", &target)
                .args(["build", "--release", "-p", "fort", "-p", "fortd"]),
        )?;
        if !built {
            return Err(e2e(format!("synthetic release {k} did not build")));
        }
        let out = run_dir.join("synthetic").join(k.to_string());
        std::fs::create_dir_all(&out).map_err(XtaskError::io(&out))?;
        for bin in ["fort", "fortd"] {
            let from = target.join("release").join(bin);
            std::fs::copy(&from, out.join(bin)).map_err(XtaskError::io(&from))?;
        }
        builds.push(json!({
            "k": k,
            "state_schema": state_last + k,
            "ledger_schema": ledger_last + k,
            "sha256": sha256(&out.join("fortd"))?,
        }));
    }
    Ok(builds)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{copy_source, last_version, mark, noop_migration, steps};

    #[test]
    fn each_step_adds_one_noop_migration_per_database() {
        assert_eq!(
            noop_migration(6, 1),
            (
                "0007_e2e_noop_1.sql".to_owned(),
                "CREATE TABLE e2e_noop_1 (x INTEGER);\n".to_owned()
            )
        );
        assert_eq!(noop_migration(1, 7).0, "0008_e2e_noop_7.sql");
        let names = [
            "0001_initial.sql",
            "0006_approval_decisions_seq.sql",
            "README.md",
            "0002_x.sql",
        ];
        assert_eq!(last_version(names), 6);
        assert_eq!(last_version([]), 0);
    }

    #[test]
    fn the_source_copy_needs_no_git_and_skips_build_outputs() {
        let dir = std::env::temp_dir().join(format!("fort-synth-copy-{}", std::process::id()));
        let (root, src) = (dir.join("root"), dir.join("src"));
        for f in [
            "crates/a/src/lib.rs",
            "target/e2e/run/big.bin",
            "console/node_modules/x.js",
        ] {
            let path = root.join(f);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "x").unwrap();
        }
        std::fs::create_dir_all(&src).unwrap();
        // No `.git` anywhere: the VM's tree, as `git archive` extracted it.
        copy_source(&root, &src).unwrap();
        assert!(src.join("crates/a/src/lib.rs").is_file());
        assert!(!src.join("target").exists());
        assert!(!src.join("console/node_modules").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_chain_length_is_bounded() {
        assert_eq!(steps("steps = 7\n").unwrap(), 7);
        assert!(steps("steps = 0\n").is_err());
        assert!(steps("steps = 99\n").is_err());
        assert!(steps("nothing = 1\n").is_err());
    }

    #[test]
    fn images_json_marks_synthetic_releases_as_a_bool() {
        let base = r#"{"images": {"driver": "sha256:ab"}, "manifest_rewritten": false}"#;
        let builds = [json!({"k": 1, "state_schema": 7, "ledger_schema": 2, "sha256": "cd"})];
        let marked: serde_json::Value =
            serde_json::from_str(&mark(base, &builds).unwrap()).unwrap();
        assert_eq!(marked["synthetic_releases"], true);
        assert_eq!(marked["synthetic_builds"][0]["k"], 1);
        assert_eq!(marked["images"]["driver"], "sha256:ab", "the rest is kept");
        let none: serde_json::Value = serde_json::from_str(&mark(base, &[]).unwrap()).unwrap();
        assert_eq!(none["synthetic_releases"], false);
    }
}
