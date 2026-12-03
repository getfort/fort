//! Where a run's `fort` and `fortd` live while the suite runs (SPA-681): a folder of their own
//! under [`ROOT`], owned by root and open to every user, never the checkout. The suites run
//! `sudo -u <user> fort …` as other users, who cannot enter the runner's home (GitHub's
//! `/home/runner`, or any stock Ubuntu home, which is 0750). The folder holds exactly the bytes
//! staging checked or built, so the sha256s the release gate binds are unchanged.
//!
//! Every folder on the way, [`ROOT`] included, must be a real folder owned by root that no one
//! else can write to; anything else stops staging (ENF-011's fail-closed rule, applied here so a
//! user cannot swap the binary the suite then runs as root).

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::stage::{e2e, sha256};
use crate::report::{Result, XtaskError};

/// The parent of every run's folder.
pub const ROOT: &str = "/usr/local/libexec/fort-e2e";

/// A run's folder under `root`: named after the run folder (`target/e2e/<run>`).
pub fn dir_in(root: &Path, run_dir: &Path) -> Result<PathBuf> {
    let name = run_dir
        .file_name()
        .ok_or_else(|| e2e(format!("{} has no name", run_dir.display())))?;
    Ok(root.join(name))
}

/// Who must own the folders, and from where up they are checked.
#[derive(Debug, Clone, Copy)]
pub struct Trust<'a> {
    /// The uid every folder on the way must belong to: 0 for a real run.
    pub owner: u32,
    /// The highest folder checked: `/` for a real run.
    pub top: &'a Path,
}

/// A real run's: everything from `/` down, owned by root.
#[must_use]
pub fn root_trust() -> Trust<'static> {
    Trust {
        owner: 0,
        top: Path::new("/"),
    }
}

/// Writes each `(name, bytes, mode)` into a new folder for this run under `root` (created 0755
/// when missing), and returns that folder. Every folder from `trust.top` down to it must pass
/// [`safe_dir`], the existing ones before anything is created, and all of them again after. A
/// run folder that is already there is refused, so no leftover or planted file
/// is ever run.
pub fn place(
    root: &Path,
    run_dir: &Path,
    trust: Trust<'_>,
    files: &[(&str, &[u8], u32)],
) -> Result<PathBuf> {
    let on_the_way = || root.ancestors().take_while(|d| d.starts_with(trust.top));
    // The folders already there are checked before anything is created or changed under them.
    for dir in on_the_way().filter(|d| std::fs::symlink_metadata(d).is_ok()) {
        safe_dir(dir, trust.owner)?;
    }
    // 0755 for every folder made on the way: a umask can only take bits away; the mode is then
    // set for a umask that took the others' bits.
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(root)
        .map_err(XtaskError::io(root))?;
    set_mode(root, 0o755)?;
    for dir in on_the_way() {
        safe_dir(dir, trust.owner)?;
    }
    let out = dir_in(root, run_dir)?;
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&out)
        .map_err(XtaskError::io(&out))?;
    set_mode(&out, 0o755)?;
    safe_dir(&out, trust.owner)?;
    for (name, bytes, mode) in files {
        let path = out.join(name);
        std::fs::write(&path, bytes).map_err(XtaskError::io(&path))?;
        set_mode(&path, *mode)?;
    }
    Ok(out)
}

/// Refuses shipped binaries that are not this checkout's: `release.toml` must be the checkout's
/// `EMBEDDED` text, and every binary must embed it. An empty manifest matches nothing.
pub fn check_shipped(embedded: &str, release_toml: &str, binaries: &[(&str, &[u8])]) -> Result<()> {
    if embedded.is_empty() {
        return Err(e2e("the checkout's EMBEDDED manifest is empty"));
    }
    if release_toml != embedded {
        return Err(e2e(
            "release.toml is not this checkout's EMBEDDED manifest: the shipped binaries are not this tag's",
        ));
    }
    for (name, bytes) in binaries {
        if !bytes
            .windows(embedded.len())
            .any(|w| w == embedded.as_bytes())
        {
            return Err(e2e(format!(
                "{name} does not embed this checkout's manifest"
            )));
        }
    }
    Ok(())
}

/// Checks the shipped files in `dir` against `embedded`, then writes exactly the bytes it checked
/// into this run's folder under `home` ([`place`]), which becomes the run's release
/// folder. Returns that folder and the sha256 of the shipped `release.toml`, which
/// `release e2e-result` reads back from `images.json`.
pub fn use_shipped(
    dir: &Path,
    (home, trust): (&Path, Trust<'_>),
    run_dir: &Path,
    embedded: &str,
) -> Result<(PathBuf, String)> {
    let read = |name: &str| -> Result<Vec<u8>> {
        let path = dir.join(name);
        std::fs::read(&path).map_err(XtaskError::io(&path))
    };
    let toml_bytes = read("release.toml")?;
    let release_toml = std::str::from_utf8(&toml_bytes)
        .map_err(|_| e2e("release.toml is not UTF-8"))?
        .to_owned();
    let (fort, fortd) = (read("fort")?, read("fortd")?);
    check_shipped(
        embedded,
        &release_toml,
        &[("fort", &fort), ("fortd", &fortd)],
    )?;
    let files = [
        ("fort", fort.as_slice(), 0o755),
        ("fortd", fortd.as_slice(), 0o755),
        ("release.toml", toml_bytes.as_slice(), 0o644),
    ];
    let out = place(home, run_dir, trust, &files)?;
    let sha = sha256(&out.join("release.toml"))?;
    Ok((out, sha))
}

/// The `fort` and `fortd` just built in `dir`, written into this run's folder under
/// [`ROOT`], which becomes the run's release folder.
pub fn place_built(dir: &Path, run_dir: &Path) -> Result<PathBuf> {
    let read = |name: &str| -> Result<Vec<u8>> {
        let path = dir.join(name);
        std::fs::read(&path).map_err(XtaskError::io(&path))
    };
    let (fort, fortd) = (read("fort")?, read("fortd")?);
    let files = [
        ("fort", fort.as_slice(), 0o755),
        ("fortd", fortd.as_slice(), 0o755),
    ];
    place(Path::new(ROOT), run_dir, root_trust(), &files)
}

/// Removes this run's folder under [`ROOT`] (at teardown); a folder already gone is fine.
pub fn remove(run_dir: &Path) -> Result<()> {
    let dir = dir_in(Path::new(ROOT), run_dir)?;
    match std::fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(XtaskError::io(&dir)(e)),
        _ => Ok(()),
    }
}

/// A real folder (not a link) owned by `owner` that neither its group nor others can write to.
pub fn safe_dir(dir: &Path, owner: u32) -> Result<()> {
    let meta = std::fs::symlink_metadata(dir).map_err(XtaskError::io(dir))?;
    let mode = meta.permissions().mode();
    if !meta.is_dir() || meta.uid() != owner || mode & 0o022 != 0 {
        return Err(e2e(format!(
            "{} must be a folder owned by uid {owner} that only its owner can write to (uid {}, mode {:o})",
            dir.display(),
            meta.uid(),
            mode & 0o7777
        )));
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(XtaskError::io(path))
}

#[cfg(test)]
#[path = "binhome_tests.rs"]
mod tests;
