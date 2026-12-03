//! Local images a suite builds, and the manifest rewrite that pins them (the accepted M18a
//! approach for M18b–d): a suite's `images/probe/Dockerfile` is built here and the probe is
//! pinned for this run's binaries only, on a disposable machine. In source mode that happens even
//! when the shipped manifest pins a probe; release mode builds none and pulls the pinned one.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use super::stage::{e2e, text};
use crate::cmd;
use crate::report::Result;

const DAEMON_JSON: &str = "/etc/docker/daemon.json";

/// The byte range of the TOML inside `pub const EMBEDDED: &str = r#"…"#;`.
pub fn embedded_span(source: &str) -> Result<(usize, usize)> {
    let open = "pub const EMBEDDED: &str = r#\"";
    let start = source
        .find(open)
        .map(|i| i + open.len())
        .ok_or_else(|| e2e("manifest source: no EMBEDDED manifest"))?;
    let len = source
        .get(start..)
        .and_then(|s| s.find("\"#"))
        .ok_or_else(|| e2e("EMBEDDED manifest is not closed"))?;
    Ok((start, start + len))
}

/// `source` with `[fort.images] probe` set to `image`: an existing assignment is replaced, and
/// when the manifest has none the key, and the table if needed, is added inside the embedded
/// TOML. The result is parsed back and must
/// read `image` at `fort.images.probe`, or this fails.
pub fn pin_probe(source: &str, image: &str) -> Result<String> {
    let (start, end) = embedded_span(source)?;
    let toml_text = source.get(start..end).unwrap_or_default();
    let assignment = format!("probe           = \"{image}\"");
    let mut in_images = false;
    let mut done = false;
    let mut lines: Vec<String> = Vec::new();
    for line in toml_text.lines() {
        let t = line.trim_start();
        if t.starts_with('[') {
            in_images = t.starts_with("[fort.images]");
            if in_images && !done {
                // The key goes straight under the header; an old assignment below is dropped.
                lines.push(line.to_owned());
                lines.push(assignment.clone());
                done = true;
                continue;
            }
        }
        if in_images && t.starts_with("probe") && t.contains('=') {
            continue;
        }
        lines.push(line.to_owned());
    }
    if !done {
        lines.push(String::new());
        lines.push("[fort.images]".to_owned());
        lines.push(assignment);
    }
    let patched = format!(
        "{}{}\n{}",
        source.get(..start).unwrap_or_default(),
        lines.join("\n"),
        source.get(end..).unwrap_or_default()
    );
    let table = super::stage::embedded_manifest(&patched)?;
    if text(&table, &["fort", "images", "probe"]) != Some(image) {
        return Err(e2e("the rewritten manifest does not pin the probe"));
    }
    Ok(patched)
}

/// Whether `docker info` output shows the containerd image store, where an image's ID is its
/// manifest digest and `repo@sha256:<id>` resolves locally. (On the classic store the ID is the
/// config hash and such a reference would be pulled from a registry.)
pub fn containerd_store(docker_info: &str) -> bool {
    docker_info.contains("io.containerd.snapshotter")
}

/// `daemon.json` text with the containerd image store switched on, keeping other settings.
pub fn daemon_json_with_containerd(existing: &str) -> Result<String> {
    let mut doc: serde_json::Value = if existing.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(existing).map_err(|e| e2e(format!("{DAEMON_JSON}: {e}")))?
    };
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| e2e(format!("{DAEMON_JSON} is not a JSON object")))?;
    let features = obj
        .entry("features")
        .or_insert_with(|| serde_json::json!({}));
    let features = features
        .as_object_mut()
        .ok_or_else(|| e2e(format!("{DAEMON_JSON}: `features` is not an object")))?;
    features.insert("containerd-snapshotter".to_owned(), true.into());
    serde_json::to_string_pretty(&doc).map_err(|e| e2e(format!("{DAEMON_JSON}: {e}")))
}

fn docker_info() -> Result<String> {
    cmd::stdout(Command::new("docker").args(["info", "--format", "{{.DriverStatus}}"]))
}

/// Switches Docker to the containerd image store, on a disposable machine only, so a locally
/// built image has a manifest digest that resolves without a registry.
fn ensure_containerd_store() -> Result<()> {
    if containerd_store(&docker_info()?) {
        return Ok(());
    }
    if super::host::place(&super::host::Env::real()) != super::host::Place::InPlace {
        return Err(e2e(
            "refusing to change Docker's image store outside a disposable machine",
        ));
    }
    let existing = std::fs::read_to_string(DAEMON_JSON).unwrap_or_default();
    let merged = daemon_json_with_containerd(&existing)?;
    std::fs::write(DAEMON_JSON, merged).map_err(|e| e2e(format!("write {DAEMON_JSON}: {e}")))?;
    cmd::stdout(Command::new("systemctl").args(["restart", "docker"]))?;
    for _ in 0..30 {
        if docker_info().is_ok_and(|i| containerd_store(&i)) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    Err(e2e(
        "Docker did not come back on the containerd image store",
    ))
}

/// Where the build context of the image in `dir` (`images/<name>`) is. `dir/context` may be:
/// - absent: the image's own directory;
/// - a directory: that directory;
/// - a one-line file naming a directory inside the repository at `root` (relative to `root`, or
///   absolute under it), for sharing sources the suites keep elsewhere, since `cargo xtask
///   check` refuses symlinks. The target must exist, may not use `..`, and no part of its path
///   may be a symlink, so it can't lead outside the repository.
pub fn context_dir(root: &Path, dir: &Path) -> Result<PathBuf> {
    let context = dir.join("context");
    let Ok(meta) = std::fs::symlink_metadata(&context) else {
        return Ok(dir.to_path_buf());
    };
    if meta.is_dir() {
        return Ok(context);
    }
    if !meta.is_file() {
        return Err(e2e(format!(
            "{} is neither a directory nor a one-line file",
            context.display()
        )));
    }
    let text = std::fs::read_to_string(&context)
        .map_err(|e| e2e(format!("{}: {e}", context.display())))?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let (Some(target), None) = (lines.next(), lines.next()) else {
        return Err(e2e(format!(
            "{} must name one directory on one line",
            context.display()
        )));
    };
    redirect(root, target).map_err(|why| e2e(format!("{}: {why}", context.display())))
}

/// `target` (inside the repository at `root`) as a directory path, or why it is refused.
fn redirect(root: &Path, target: &str) -> std::result::Result<PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("the repository root: {e}"))?;
    let given = Path::new(target);
    let relative = if given.is_absolute() {
        given
            .strip_prefix(&root)
            .map_err(|_| format!("{target} is outside the repository"))?
    } else {
        given
    };
    let mut at = root.clone();
    for part in relative.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => {
                at.push(name);
                let meta = std::fs::symlink_metadata(&at)
                    .map_err(|_| format!("{target} does not exist"))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("{target} goes through a symlink"));
                }
            }
            _ => return Err(format!("{target} may not use `..` or leave the repository")),
        }
    }
    if at == root || !at.is_dir() {
        return Err(format!("{target} is not a directory inside the repository"));
    }
    Ok(at)
}

/// The `docker build` arguments for the image in `dir` (`images/<name>`), tagged `tag`: the
/// build context is [`context_dir`], and the Dockerfile is always `dir/Dockerfile`, so a suite
/// can keep fixtures and shared files in the context without copying them next to it.
pub fn build_args(root: &Path, dir: &Path, tag: &str) -> Result<Vec<String>> {
    let context = context_dir(root, dir)?;
    let text = |p: &Path| p.to_string_lossy().into_owned();
    Ok(vec![
        "build".to_owned(),
        "-t".to_owned(),
        tag.to_owned(),
        "-f".to_owned(),
        text(&dir.join("Dockerfile")),
        text(&context),
    ])
}

/// Local images a suite builds: `tests/e2e/<suite>/images/<name>/Dockerfile`, tagged
/// `localhost/fort-e2e/<name>:local` ([`fort_e2e::local_image`]; context `images/<name>/context` if present), by name and manifest digest (`sha256:…`). `skip` names images
/// that are not built ([`super::stage::skipped_images`]: the probe, in release mode only). Each digest must resolve locally as
/// `localhost/fort-e2e/<name>@<digest>`, the form the manifest and bundles pin, or this fails.
pub fn local_images(root: &Path, suite: &str, skip: &[&str]) -> Result<BTreeMap<String, String>> {
    let dir = root.join("tests/e2e").join(suite).join("images");
    let mut digests = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(digests);
    };
    let mut store_ready = false;
    for entry in entries
        .flatten()
        .filter(|e| e.path().join("Dockerfile").is_file())
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        if skip.contains(&name.as_str()) {
            continue;
        }
        if !store_ready {
            ensure_containerd_store()?;
            store_ready = true;
        }
        let tag = fort_e2e::local_image::tag(&name);
        cmd::stdout(Command::new("docker").args(build_args(root, &entry.path(), &tag)?))?;
        let id = cmd::stdout(
            Command::new("docker").args(["image", "inspect", "--format", "{{.Id}}", &tag]),
        )?;
        let id = id.trim().to_owned();
        let pinned = fort_e2e::local_image::pinned(&name, &id);
        if !cmd::output(Command::new("docker").args(["image", "inspect", &pinned]))?
            .status
            .success()
        {
            return Err(e2e(format!(
                "{pinned} does not resolve locally (the image ID is not a manifest digest)"
            )));
        }
        digests.insert(name, id);
    }
    Ok(digests)
}

/// Whether the manifest already pins `[fort.images] probe` by digest (not the `<…>` placeholder).
pub fn probe_pinned(manifest: &toml::Table) -> bool {
    text(manifest, &["fort", "images", "probe"])
        .is_some_and(|p| p.contains("@sha256:") && !p.contains("<…>"))
}

/// `<run>/images.json`: the local images and whether the binaries came from a rewritten manifest.
pub fn images_json(images: &BTreeMap<String, String>, rewritten: &[String]) -> String {
    let doc = serde_json::json!({
        "images": images,
        "manifest_rewritten": !rewritten.is_empty(),
        "rewritten": rewritten,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

#[cfg(test)]
#[path = "images_tests.rs"]
mod tests;
