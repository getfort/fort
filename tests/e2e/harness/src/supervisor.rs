//! The supervisor image the sandbox proxy checks provider certificates against.
//!
//! The sandbox proxy lives in the sandbox's supervisor, a separate container made from the
//! supervisor image the gateway names in `gateway.toml` (`supervisor_image`), and it trusts only
//! that image's own certificate store. So when a suite carries `tests/e2e/<suite>/model-ca`,
//! `cargo xtask e2e` derives one image from the pinned supervisor plus the run's test CA (the
//! one the fake model server answers under) and records it in the run's `images.json`.
//! [`use_derived_supervisor`] points the INSTALLED `gateway.toml` at it, before any sandbox
//! exists, and [`restore_supervisor_if_left`] puts the file back. The manifest and the shipped
//! binaries are untouched.

use std::io;
use std::path::Path;
use std::process::Command;

/// The installed gateway's config.
pub const GATEWAY_TOML: &str = "/etc/openshell/gateway.toml";
const BACKUP_DIR: &str = "/run/fort-e2e";
const SUPERVISOR_BACKUP: &str = "/run/fort-e2e/gateway.toml.supervisor-orig";

fn fail(what: &str, why: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{what}: {why}"))
}

fn restart_gateway() -> io::Result<()> {
    let out = Command::new("systemctl")
        .args(["restart", "openshell-gateway"])
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(fail(
            "systemctl restart openshell-gateway",
            String::from_utf8_lossy(&out.stderr).trim(),
        ))
    }
}

/// Whether `image` is `<repository>@sha256:<64 lowercase hex>` and nothing after it (SEC-009: an
/// image is selected by digest, never by tag).
pub fn is_digest_pinned(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(repo, hex)| {
        !repo.is_empty()
            && hex.len() == 64
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// `toml` with its one `supervisor_image` line pointing at `image`, everything else byte for
/// byte; `None` unless the line is there exactly once and `image` is [`is_digest_pinned`].
pub fn with_supervisor_image(toml: &str, image: &str) -> Option<String> {
    if !is_digest_pinned(image) {
        return None;
    }
    let is_line = |l: &str| {
        l.trim_start()
            .strip_prefix("supervisor_image")
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    };
    if toml.lines().filter(|l| is_line(l)).count() != 1 {
        return None;
    }
    let mut out = String::with_capacity(toml.len());
    for line in toml.split_inclusive('\n') {
        if is_line(line) {
            let end = &line[line.trim_end_matches(['\n', '\r']).len()..];
            out.push_str("supervisor_image        = \"");
            out.push_str(image);
            out.push('"');
            out.push_str(end);
        } else {
            out.push_str(line);
        }
    }
    Some(out)
}

/// Puts a backup of `gateway.toml` left by an earlier run that died before its restore back over
/// `gateway.toml`, and removes it. Call it BEFORE `fort up`: the file is then the original, never
/// the derived one (even if `fort up` fails), and no stale backup is left to be copied over the
/// install `fort up` renders. No restart: `fort up` applies the file.
pub fn restore_stale_backup() -> io::Result<()> {
    restore_file(Path::new(SUPERVISOR_BACKUP), Path::new(GATEWAY_TOML))
}

fn restore_file(backup: &Path, toml: &Path) -> io::Result<()> {
    if !backup.exists() {
        return Ok(());
    }
    put_back(backup, toml).map_err(|e| fail("restore gateway.toml from a stale backup", e))?;
    std::fs::remove_file(backup).map_err(|e| fail("remove the stale backup", e))
}

/// `backup`'s bytes written into the existing `toml`, which keeps its owner and mode. Not
/// `fs::copy`: that also copies the backup's permission bits (a new file, the default mode),
/// and `fort doctor` D09 then fails on `gateway.toml` (M18d VM run 12).
fn put_back(backup: &Path, toml: &Path) -> io::Result<()> {
    std::fs::write(toml, std::fs::read(backup)?)
}

/// An error when `backup` exists. [`restore_stale_backup`] ran before `fort up`, which put a
/// leftover backup back over `gateway.toml` and removed it; a backup here means something saved
/// one since, and saving over it would lose the real original.
fn refuse_leftover(backup: &Path) -> io::Result<()> {
    if backup.exists() {
        Err(fail(
            "gateway.toml backup",
            format!(
                "{} already exists; refusing to overwrite it",
                backup.display()
            ),
        ))
    } else {
        Ok(())
    }
}

/// Whether the run's `images.json` asks for the switch: `supervisor_derived` true means yes, false
/// means no, and anything else (missing, `null`, a string, a number) is an error, never a quiet
/// skip: a run whose record cannot be read must not go on as if it had none.
fn switch_wanted(record: &serde_json::Value) -> io::Result<bool> {
    match record.get("supervisor_derived") {
        Some(serde_json::Value::Bool(derived)) => Ok(*derived),
        other => Err(fail(
            "images.json",
            format!("supervisor_derived is missing or not a boolean ({other:?})"),
        )),
    }
}

/// When `run/images.json` records a derived supervisor image (`supervisor_derived` true, and
/// `supervisor_proof.image`, the reference `cargo xtask e2e` saved it under), points the installed
/// `gateway.toml` at it and restarts the gateway. Does nothing for a run with none. The original
/// file is kept for [`restore_supervisor_if_left`]; an existing backup is an error, never
/// overwritten and never copied over the install.
pub fn use_derived_supervisor(run: &Path) -> io::Result<()> {
    let text = std::fs::read_to_string(run.join("images.json"))
        .map_err(|e| fail("read images.json", e))?;
    let record: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| fail("images.json", e))?;
    if !switch_wanted(&record)? {
        return Ok(());
    }
    let image = record
        .pointer("/supervisor_proof/image")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            fail(
                "images.json",
                "supervisor_derived without supervisor_proof.image",
            )
        })?;
    refuse_leftover(Path::new(SUPERVISOR_BACKUP))?;
    let original =
        std::fs::read_to_string(GATEWAY_TOML).map_err(|e| fail("read gateway.toml", e))?;
    let edited = with_supervisor_image(&original, image).ok_or_else(|| {
        fail(
            "gateway.toml",
            "no single supervisor_image line, or the image is not pinned by @sha256: digest",
        )
    })?;
    std::fs::create_dir_all(BACKUP_DIR).map_err(|e| fail("backup dir", e))?;
    std::fs::write(SUPERVISOR_BACKUP, &original).map_err(|e| fail("backup gateway.toml", e))?;
    std::fs::write(GATEWAY_TOML, edited).map_err(|e| fail("edit gateway.toml", e))?;
    restart_gateway()
}

/// [`use_derived_supervisor`] undone: `gateway.toml` back byte for byte and the gateway
/// restarted, when a backup is still there. Safe to call at any time.
pub fn restore_supervisor_if_left() -> io::Result<()> {
    if restore_supervisor_file_if_left()? {
        restart_gateway()
    } else {
        Ok(())
    }
}

/// [`restore_supervisor_if_left`] without the restart, for a caller that restarts the gateway
/// itself, once and only when it is safe: `true` when a backup was put back.
pub fn restore_supervisor_file_if_left() -> io::Result<bool> {
    if !Path::new(SUPERVISOR_BACKUP).exists() {
        return Ok(false);
    }
    put_back(Path::new(SUPERVISOR_BACKUP), Path::new(GATEWAY_TOML))
        .map_err(|e| fail("restore gateway.toml", e))?;
    let _ = std::fs::remove_file(SUPERVISOR_BACKUP);
    Ok(true)
}

#[cfg(test)]
#[path = "supervisor_tests.rs"]
mod tests;
