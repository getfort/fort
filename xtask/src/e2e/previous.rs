//! The released install the `upgrade` suite starts from (task M26a): before the guard, the
//! published release named in `tests/e2e/upgrade/from.toml` is downloaded for this machine's
//! architecture and checked against the sha256 pinned there, unpacked into `<run>/previous/`
//! (`fort`, `fortd`, `release.toml`), and its own pinned OpenShell gateway tarball and images
//! are fetched as its `release.toml` names them, into `<run>/previous/openshell-gateway.tar.gz`
//! and `<run>/previous/images/`. The suite installs that release first and then upgrades it in
//! place with this build's `fort up`. A pin still set to [`UNPUBLISHED`] refuses to run: the
//! check needs the published artefacts (the card's Acceptance).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::stage::{e2e, pinned_images, sha256, text};
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The suite that starts from a published release.
pub const SUITE: &str = "upgrade";
/// The suite's pin of the release it starts from.
pub const FROM: &str = "tests/e2e/upgrade/from.toml";
/// A pin's value before the release is published.
pub const UNPUBLISHED: &str = "<unpublished>";
/// Where an archive downloaded beforehand may wait, by its file name: the repository is private,
/// so a machine without access copies it in rather than fetching it. Its sha256 is checked
/// against the pin either way.
pub const CACHE: &str = "target/e2e-previous";

/// One architecture's published archive: its URL and sha256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    /// The release tag (`v0.0.0`).
    pub tag: String,
    /// `https://…/fort-<v>-<arch>-linux.tar.gz`.
    pub url: String,
    /// The archive's sha256 (64 lowercase hex).
    pub sha256: String,
}

/// The archive `from.toml` pins for `arch` (`x86_64` or `aarch64`). An unpublished pin, a
/// missing key or a sha256 that is not 64 lowercase hex is an error, never a download.
pub fn archive(from_toml: &str, arch: &str) -> Result<Archive> {
    let table: toml::Table = from_toml
        .parse()
        .map_err(|e: toml::de::Error| e2e(format!("{FROM}: {e}")))?;
    let get = |path: &[&str]| {
        text(&table, path)
            .map(str::to_owned)
            .ok_or_else(|| e2e(format!("{FROM}: no {}", path.join("."))))
    };
    let (tag, url, sha) = (
        get(&["tag"])?,
        get(&[arch, "url"])?,
        get(&[arch, "sha256"])?,
    );
    if url == UNPUBLISHED || sha == UNPUBLISHED {
        return Err(e2e(format!(
            "{FROM}: {tag} is not published for {arch} yet; the upgrade check runs only after the release (fill its url and sha256)"
        )));
    }
    let hex = sha.len() == 64
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !hex {
        return Err(e2e(format!("{FROM}: {arch}.sha256 is not a sha256")));
    }
    if !url.starts_with("https://") {
        return Err(e2e(format!("{FROM}: {arch}.url is not https")));
    }
    Ok(Archive {
        tag,
        url,
        sha256: sha,
    })
}

/// The one top-level directory an unpacked archive holds (`fort-<v>-<arch>-linux`).
pub fn unpacked_dir(root: &Path) -> Result<PathBuf> {
    let dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .map_err(XtaskError::io(root))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    match dirs.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(e2e(format!(
            "the release archive holds {} directories, not one",
            dirs.len()
        ))),
    }
}

/// `a`'s archive at `to`: the copy in [`CACHE`] when there is one, else downloaded; refused
/// unless its sha256 is the pin's.
pub fn fetch(root: &Path, a: &Archive, to: &Path) -> Result<()> {
    let name = a.url.rsplit('/').next().unwrap_or_default();
    let cached = root.join(CACHE).join(name);
    if !name.is_empty() && cached.is_file() {
        eprintln!("xtask: e2e: {} archive from {}", a.tag, cached.display());
        std::fs::copy(&cached, to).map_err(XtaskError::io(&cached))?;
    } else {
        cmd::stdout(
            Command::new("curl")
                .args(["-fsSL", "-o"])
                .arg(to)
                .arg(&a.url),
        )?;
    }
    let got = sha256(to)?;
    if got != a.sha256 {
        return Err(e2e(format!(
            "{} archive sha256 {got} is not {FROM}'s {}",
            a.tag, a.sha256
        )));
    }
    Ok(())
}

/// For [`SUITE`] only: the published release in `<run>/previous/`, with its own gateway tarball
/// and images; `None` for every other suite.
pub fn stage(root: &Path, run_dir: &Path, suite: &str) -> Result<Option<PathBuf>> {
    if suite != SUITE {
        return Ok(None);
    }
    let path = root.join(FROM);
    let from = std::fs::read_to_string(&path).map_err(XtaskError::io(&path))?;
    let a = archive(&from, std::env::consts::ARCH)?;
    let dir = run_dir.join("previous");
    let unpack = dir.join("archive");
    std::fs::create_dir_all(&unpack).map_err(XtaskError::io(&unpack))?;
    let tarball = dir.join("fort.tar.gz");
    fetch(root, &a, &tarball)?;
    cmd::stdout(
        Command::new("tar")
            .args(["-xzf"])
            .arg(&tarball)
            .arg("-C")
            .arg(&unpack),
    )?;
    let release = unpacked_dir(&unpack)?;
    for name in ["fort", "fortd", "release.toml"] {
        let from = release.join(name);
        let to = dir.join(name);
        std::fs::copy(&from, &to).map_err(XtaskError::io(&from))?;
    }
    let toml_path = dir.join("release.toml");
    let manifest: toml::Table = std::fs::read_to_string(&toml_path)
        .map_err(XtaskError::io(&toml_path))?
        .parse()
        .map_err(|e: toml::de::Error| e2e(format!("{} release.toml: {e}", a.tag)))?;
    // Its own OpenShell (v0.1.5 for v0.0.0), as its `fort up` will check it.
    super::stage::fetch_gateway(&dir, &manifest)?;
    super::stage::save_images(&dir, &previous_images(&manifest), &BTreeMap::new())?;
    Ok(Some(dir))
}

/// The old release's images to pull: its pinned OpenShell images. Fort's own probe image is left
/// out: only `fort doctor --probe` uses it, never `fort up` or this suite, and its registry is
/// private.
pub fn previous_images(manifest: &toml::Table) -> Vec<String> {
    let probe = text(manifest, &["fort", "images", "probe"]);
    pinned_images(manifest)
        .into_iter()
        .filter(|i| Some(i.as_str()) != probe)
        .collect()
}

#[cfg(test)]
#[path = "previous_tests.rs"]
mod tests;
