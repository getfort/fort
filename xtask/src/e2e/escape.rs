//! The escape build (task M18d, TRU-003). A suite that carries the marker
//! `tests/e2e/<suite>/escape-build` also gets a `fortd` built with `--cfg test_probe_escape`, the
//! test-only cfg under which `doctor --probe` reads `FORTD_TEST_PROBE_ESCAPE_TARGET` (M16b), so the
//! suite can show the probe reports an escape when one happens.
//!
//! It is kept apart from the normal binaries: it is built only on a disposable machine, in its
//! own target directory ([`TARGET_DIR`]), and copied only to `<run>/fortd.escape`. The normal
//! `target/release/fortd` is never built with the cfg and never overwritten, and no release or
//! packaging path names either location.
//!
//! The staged binary leaves the run with the suite's private inputs, so its sha256 is recorded
//! as it is staged, in `RECORD`, which stays. The release gate reads that record through
//! `staged_sha256` (task M20a, coordinator decision on #212, issuecomment-7077334892).

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::host::{self, Place};
use super::stage::{Staged, e2e};
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The marker file, in `tests/e2e/<suite>/`, that asks for the escape build.
pub const MARKER: &str = "escape-build";
/// The escape build's own target directory, relative to the checkout.
pub const TARGET_DIR: &str = "target/e2e-escape";
/// The rustc flags that turn the escape on, for the escape build only.
pub const CFG: &str = "--cfg test_probe_escape";
/// The cfg's name, which no inherited rustflags of the normal build may carry.
const CFG_NAME: &str = "test_probe_escape";
/// The file name of the staged escape binary in the run directory.
pub const STAGED_NAME: &str = "fortd.escape";
/// The variable that hands the suite the escape binary's path.
pub const ENV: &str = "FORT_E2E_ESCAPE_FORTD";
/// The run directory's record of the staged escape binary's sha256: one lowercase 64-hex line.
/// It stays when the binary is removed, for the release gate (M20a).
pub(crate) const RECORD: &str = "escape-build.sha256";

/// Whether `suite` asks for the escape build: true only when its marker is a regular file. A
/// directory, a symlink or anything else there is an error, never a quiet "no".
pub fn wanted(root: &Path, suite: &str) -> Result<bool> {
    let marker = root.join("tests/e2e").join(suite).join(MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(e2e(format!(
            "{} must be a regular file (not a directory or a symlink)",
            marker.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(XtaskError::io(&marker)(e)),
    }
}

/// The normal release build of `fort` and `fortd`, into the default `target/release`. It sets
/// no rustflags and no target directory, and refuses to run when the inherited environment
/// (`env`, normally this process's) carries the escape cfg in any `*RUSTFLAGS` variable.
pub fn normal_build(
    root: &Path,
    env: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<Command> {
    for (name, value) in env {
        let (name, value) = (name.to_string_lossy(), value.to_string_lossy());
        if name.ends_with("RUSTFLAGS") && value.contains(CFG_NAME) {
            return Err(e2e(format!(
                "{name} carries `{CFG_NAME}`: the normal fortd must never be built with the escape cfg"
            )));
        }
    }
    let mut command = cmd::cargo();
    command
        .current_dir(root)
        .args(["build", "--release", "-p", "fort", "-p", "fortd"]);
    Ok(command)
}

/// The escape build: `fortd` alone, in [`TARGET_DIR`], with `RUSTFLAGS` set to [`CFG`] for this
/// one command. `CARGO_ENCODED_RUSTFLAGS` is removed, since it would take precedence.
#[must_use]
pub fn escape_build(root: &Path) -> Command {
    let mut command = cmd::cargo();
    command
        .current_dir(root)
        .args(["build", "--release", "-p", "fortd", "--target-dir"])
        .arg(root.join(TARGET_DIR))
        .env("RUSTFLAGS", CFG)
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    command
}

/// Where the escape build leaves `fortd`: never the normal `target/release/fortd`.
#[must_use]
pub fn built_binary(root: &Path) -> PathBuf {
    root.join(TARGET_DIR).join("release/fortd")
}

/// Builds the escape `fortd`, copies it to `<run>/fortd.escape` (`0755`) and records its sha256
/// (`RECORD`); returns the copy's path.
/// Only on a disposable machine, as the manifest rewrite.
pub fn build(root: &Path, run_dir: &Path) -> Result<PathBuf> {
    build_on(host::place(&host::Env::real()), root, run_dir)
}

/// [`build`] on a machine `place` has classified; refuses before anything runs unless it is
/// [`Place::InPlace`].
pub fn build_on(place: Place, root: &Path, run_dir: &Path) -> Result<PathBuf> {
    if place != Place::InPlace {
        return Err(e2e(
            "refusing to build the escape fortd outside a disposable machine",
        ));
    }
    if !cmd::status(&mut escape_build(root))? {
        return Err(e2e("cargo build of the escape fortd failed"));
    }
    let (from, to) = (built_binary(root), run_dir.join(STAGED_NAME));
    std::fs::copy(&from, &to).map_err(XtaskError::io(&from))?;
    std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755))
        .map_err(XtaskError::io(&to))?;
    record(run_dir, &to)?;
    Ok(to)
}

/// Writes `binary`'s sha256 to `<run_dir>/`[`RECORD`]: a temporary file, then a rename, so a
/// reader never sees half a record.
fn record(run_dir: &Path, binary: &Path) -> Result<()> {
    let bytes = std::fs::read(binary).map_err(XtaskError::io(binary))?;
    let line = format!("{}\n", crate::release::sums::sha256_hex(&bytes));
    let (tmp, path) = (run_dir.join(format!("{RECORD}.tmp")), run_dir.join(RECORD));
    std::fs::write(&tmp, line).map_err(XtaskError::io(&tmp))?;
    std::fs::rename(&tmp, &path).map_err(XtaskError::io(&path))
}

/// The sha256 [`build_on`] recorded for the run's escape binary: `None` when the run staged none
/// (no [`RECORD`]). A record that can't be read, or isn't exactly one lowercase 64-hex line, is
/// an error, so the release gate refuses (ENF-011).
pub(crate) fn staged_sha256(run: &Path) -> Result<Option<String>> {
    let path = run.join(RECORD);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(XtaskError::io(&path)(e)),
    };
    let hex = text.strip_suffix('\n').unwrap_or(&text);
    let valid = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if valid {
        Ok(Some(hex.to_owned()))
    } else {
        Err(e2e(format!(
            "{} is not one lowercase 64-hex sha256 line",
            path.display()
        )))
    }
}

/// The escape binary for `suite`: built when the suite is marked, `None` otherwise.
pub fn stage(root: &Path, run_dir: &Path, suite: &str) -> Result<Option<PathBuf>> {
    if wanted(root, suite)? {
        build(root, run_dir).map(Some)
    } else {
        Ok(None)
    }
}

/// Removes the suite's private inputs from `run_dir` when the suite is over, before the run's
/// artefacts are collected: the escape binary ([`STAGED_NAME`]) and the secrets folder
/// ([`fort_e2e::PRIVATE_DIR`]). The run folder is uploaded whole as a CI artefact, and a test
/// binary that leaks is no artefact. Absent ones are fine. The binary's `RECORD` stays.
pub fn remove_private_inputs(run_dir: &Path) {
    let _ = std::fs::remove_file(run_dir.join(STAGED_NAME));
    let _ = std::fs::remove_dir_all(run_dir.join(fort_e2e::PRIVATE_DIR));
}

/// Sets [`ENV`] on the suite's command only when `staged` carries an escape binary; otherwise
/// removes it, so an inherited value never reaches an unmarked suite.
pub fn suite_env<'a>(command: &'a mut Command, staged: &Staged) -> &'a mut Command {
    match &staged.escape {
        Some(path) => command.env(ENV, path),
        None => command.env_remove(ENV),
    }
}

#[cfg(test)]
#[path = "escape_tests.rs"]
mod tests;
