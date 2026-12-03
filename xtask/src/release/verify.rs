//! `cargo xtask release verify <dir> [--unsigned | --signature-only] [--trusted-key <file>]`.
//!
//! **The trust anchor never comes from the release being verified.** The key is the
//! `[signing] minisign_pubkey` of the checkout's own `manifest.rs` (the source this xtask is built
//! from, at the tag the owner pushed), or a key file given explicitly that is not inside the
//! release folder. A downloaded `release.toml`, binary or `install.sh` is never a key source.
//!
//! In order: `SHA256SUMS` against every file; the signature (key id, then `minisign -V`); then the
//! contents: `release.toml` equals the checkout's `EMBEDDED` and names the trusted key; each archive
//! holds exactly its seven files, both binaries static, marker-free and embedding the manifest;
//! `install.sh` carries the key and the version and parses; both SBOMs name the version and every
//! pinned digest; and no text asset names an image without a digest (SEC-009).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use super::assemble::{ARCHIVE_FILES, archive_dir, archive_name, layout, sbom_name};
use super::build::{Arch, BINARIES, check_built};
use super::exec::{Call, Runner, arg, refuse};
use super::licence;
use super::manifest::{self, Pinned};
use super::sums::{self, MINISIG, SUMS};
use crate::report::{Finding, Result, XtaskError};

/// What `verify` checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opts {
    /// Everything but the signature (before the owner signs).
    pub unsigned: bool,
    /// Only the signature (the CI round trip with an ephemeral key).
    pub signature_only: bool,
    /// An explicit public-key file instead of the checkout's key.
    pub trusted_key: Option<PathBuf>,
    /// What the release run's e2e gates tested ([`super::trust::tested`]): when set, each
    /// archive's `fort` and `fortd` must be exactly those (`sign` and `publish`).
    pub tested: Option<super::trust::Tested>,
}

/// The trusted public key (see the module docs).
pub fn trusted_key(root: &Path, dir: &Path, opts: &Opts) -> Result<String> {
    let key = match &opts.trusted_key {
        Some(file) => {
            let canonical = |p: &Path| p.canonicalize().map_err(XtaskError::io(p));
            if canonical(file)?.starts_with(canonical(dir)?) {
                return Err(refuse(
                    "verify",
                    "the trusted key may not come from the release folder",
                ));
            }
            key_file(file)?
        }
        None => manifest::pubkey(&manifest::embedded(root)?).ok_or_else(|| {
            refuse(
                "verify",
                "the checkout's manifest.rs has no [signing] minisign_pubkey",
            )
        })?,
    };
    sums::key_id(&key).map_err(|e| refuse("verify", format!("trusted key: {e}")))?;
    Ok(key)
}

/// The key line of a minisign public-key file (`untrusted comment: …` then the key).
pub fn key_file(file: &Path) -> Result<String> {
    let text = crate::fsutil::read(file)?;
    text.lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty() && !l.contains("comment:"))
        .map(str::to_owned)
        .ok_or_else(|| refuse("verify", format!("{}: no public key line", file.display())))
}

/// Verifies the release in `dir`; findings mean it is refused.
pub fn verify(runner: &dyn Runner, root: &Path, dir: &Path, opts: &Opts) -> Result<Vec<Finding>> {
    if opts.unsigned && opts.signature_only {
        return Err(refuse(
            "verify",
            "--unsigned and --signature-only exclude each other",
        ));
    }
    let trusted = trusted_key(root, dir, opts)?;
    if opts.signature_only {
        return signature(runner, dir, &trusted);
    }
    let finding = |m: String| Finding::new("OPS-006", m).at("release.toml");
    let Ok(text) = fs::read_to_string(dir.join("release.toml")) else {
        return Ok(vec![finding("missing or unreadable".to_owned())]);
    };
    let pinned = match manifest::read(&text) {
        Ok(p) => p,
        Err(e) => return Ok(vec![finding(e)]),
    };
    // The signature sits beside the layout; a signed check requires it below.
    let mut out = sums::check(dir, &layout(&pinned.fort_version), &[MINISIG])?;
    if !opts.unsigned && out.is_empty() {
        out = signature(runner, dir, &trusted)?;
    }
    if !out.is_empty() {
        return Ok(out);
    }
    let anchor = (trusted.as_str(), opts.tested.as_ref());
    out.extend(contents(runner, root, dir, &text, &pinned, anchor)?);
    Ok(out)
}

/// The legacy-signature shape, then `minisign -V` with the trusted key.
fn signature(runner: &dyn Runner, dir: &Path, trusted: &str) -> Result<Vec<Finding>> {
    let Ok(sig) = fs::read_to_string(dir.join(MINISIG)) else {
        return Ok(vec![
            Finding::new("OPS-006", "missing: the release is not signed").at(MINISIG),
        ]);
    };
    let found = sums::check_legacy(&sig, trusted);
    if !found.is_empty() {
        return Ok(found);
    }
    let call = Call::new("minisign", ["-V", "-P", trusted]).args([
        "-m".to_owned(),
        arg(&dir.join(SUMS))?,
        "-x".to_owned(),
        arg(&dir.join(MINISIG))?,
    ]);
    let ran = runner.run(&call)?;
    if ran.ok {
        Ok(Vec::new())
    } else {
        Ok(vec![
            Finding::new(
                "OPS-006",
                format!("minisign -V refused the signature: {}", ran.stderr),
            )
            .at(MINISIG),
        ])
    }
}

fn contents(
    runner: &dyn Runner,
    root: &Path,
    dir: &Path,
    text: &str,
    pinned: &Pinned,
    (trusted, tested): (&str, Option<&super::trust::Tested>),
) -> Result<Vec<Finding>> {
    let at = |file: &str, m: String| Finding::new("OPS-006", m).at(file.to_owned());
    let mut out = Vec::new();
    if text != manifest::embedded(root)? {
        out.push(at(
            "release.toml",
            "differs from the checkout's EMBEDDED".to_owned(),
        ));
    }
    if pinned.pubkey.as_deref() != Some(trusted) {
        out.push(at(
            "release.toml",
            "signing.minisign_pubkey is not the trusted key".to_owned(),
        ));
    }
    out.extend(manifest::check_pinned(text));
    let version = &pinned.fort_version;
    for arch in Arch::ALL {
        let tested = tested.map(|t| t.get(arch.name()));
        if tested == Some(None) {
            out.push(at(
                &archive_name(version, arch),
                "the release run tested no binaries for this architecture".to_owned(),
            ));
            continue;
        }
        let tested = tested.flatten();
        out.extend(archive(runner, (root, dir), version, arch, text, tested)?);
        let name = sbom_name(version, arch);
        let sbom = crate::fsutil::read(&dir.join(&name))?;
        out.extend(check_sbom(&name, &sbom, pinned, arch));
        out.extend(scan(&name, &sbom));
    }
    let install = crate::fsutil::read(&dir.join("install.sh"))?;
    if !install.contains(trusted) || !install.contains(version.as_str()) {
        out.push(at(
            "install.sh",
            "does not carry the trusted key and the version".to_owned(),
        ));
    }
    if !runner
        .run(&Call::new(
            "sh",
            ["-n".to_owned(), arg(&dir.join("install.sh"))?],
        ))?
        .ok
    {
        out.push(at("install.sh", "`sh -n` fails".to_owned()));
    }
    out.extend(scan("install.sh", &install));
    out.extend(scan("release.toml", text));
    Ok(out)
}

fn scan(file: &str, text: &str) -> Vec<Finding> {
    manifest::scan_images(text)
        .into_iter()
        .map(|r| {
            Finding::new("SEC-009", format!("`{r}` is not pinned by digest")).at(file.to_owned())
        })
        .collect()
}

/// The SBOM for `arch` names this `fort_version`, every pinned image by digest, and this
/// architecture's gateway tarball, never the other's.
pub fn check_sbom(name: &str, text: &str, pinned: &Pinned, arch: Arch) -> Vec<Finding> {
    let at = |m: String| vec![Finding::new("RELEASE", m).at(name.to_owned())];
    let Ok(bom) = serde_json::from_str::<Value>(text) else {
        return at("is not JSON".to_owned());
    };
    let version = bom
        .get("metadata")
        .and_then(|m| m.get("component"))
        .and_then(|c| c.get("version"));
    if version.and_then(Value::as_str) != Some(pinned.fort_version.as_str()) {
        return at("does not name this fort_version".to_owned());
    }
    let mut out = Vec::new();
    let images = pinned.images.iter().map(|i| (i.key, i.hex.as_str()));
    let gateway = pinned.gateways.iter().filter(|g| g.arch == arch);
    let wanted = images.chain(gateway.map(|g| (g.key.as_str(), g.sha256.as_str())));
    for (key, _) in wanted.filter(|(_, hex)| !text.contains(hex)) {
        out.extend(at(format!("does not name {key}'s digest")));
    }
    for other in pinned
        .gateways
        .iter()
        .filter(|g| g.arch != arch && text.contains(&g.sha256))
    {
        out.extend(at(format!(
            "names {}, another architecture's gateway",
            other.key
        )));
    }
    out
}

static SCRATCH: AtomicUsize = AtomicUsize::new(0);

fn in_archive(name: &str, file: &str, message: &str) -> Finding {
    Finding::new("OPS-006", message).at(format!("{name}/{file}"))
}

/// The archive holds exactly its folder and seven regular files, each once, with `fort` and
/// `fortd` executable by everyone (`-rwxr-xr-x`). Names come from `tar -tzf`, one per line on GNU
/// tar and bsdtar alike; types and modes from `tar -tvzf` ([`check_listing`]).
pub fn listing(runner: &dyn Runner, path: &str, name: &str, folder: &str) -> Result<Vec<Finding>> {
    let mut listed = Vec::new();
    for flags in ["-tzf", "-tvzf"] {
        let ran = runner.run(&Call::new("tar", [flags, path]))?;
        if !ran.ok {
            let message = format!("cannot be listed: {}", ran.stderr);
            return Ok(vec![in_archive(name, "", &message)]);
        }
        listed.push(String::from_utf8_lossy(&ran.stdout).into_owned());
    }
    let (names, long) = (listed.first(), listed.get(1));
    Ok(check_listing(
        names.map_or("", String::as_str),
        long.map_or("", String::as_str),
        name,
        folder,
    ))
}

/// [`listing`] over the text of `tar -tzf` (`names`) and `tar -tvzf` (`long`). Every name must be
/// the folder or one of its seven files, listed once. A `long` line must have GNU tar's six fields
/// (mode, owner/group, size, date, time, name) or bsdtar's nine (mode, links, owner, group, size,
/// month, day, time or year, name), the name last; its type must match (`d` for the folder, `-`
/// for a file), and `fort` and `fortd` must be executable by everyone.
pub fn check_listing(names: &str, long: &str, name: &str, folder: &str) -> Vec<Finding> {
    let not_ours = |entry: &str| {
        in_archive(
            name,
            entry,
            "is not one of the archive's folder and seven regular files",
        )
    };
    let dir = format!("{folder}/");
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let entries = names.lines().filter(|l| !l.is_empty());
    for entry in entries.map(|l| l.trim_start_matches("./")) {
        let file = entry.strip_prefix(dir.as_str());
        let known = entry == dir || file.is_some_and(|f| ARCHIVE_FILES.contains(&f));
        if !known {
            out.push(not_ours(entry));
        } else if !seen.insert(entry.to_owned()) {
            out.push(in_archive(name, entry, "is listed more than once"));
        }
    }
    let mut moded = 0;
    for line in long.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(mode), Some(entry)) = (fields.first(), fields.last()) else {
            continue;
        };
        let entry = entry.trim_start_matches("./");
        let want = if entry == dir { 'd' } else { '-' };
        let shaped = matches!(fields.len(), 6 | 9) && mode.len() == 10;
        if !shaped || !seen.contains(entry) || !mode.starts_with(want) {
            out.push(not_ours(entry));
            continue;
        }
        moded += 1;
        let file = entry.strip_prefix(dir.as_str()).unwrap_or("");
        let executable = mode
            .chars()
            .enumerate()
            .all(|(i, c)| !matches!(i, 3 | 6 | 9) || c == 'x');
        if BINARIES.contains(&file) && !executable {
            out.push(in_archive(
                name,
                file,
                &format!("is not executable ({mode}); it must be -rwxr-xr-x"),
            ));
        }
    }
    if out.is_empty() && moded != seen.len() {
        out.push(in_archive(
            name,
            "",
            "its long listing does not match its names",
        ));
    }
    out
}

fn archive(
    runner: &dyn Runner,
    (root, dir): (&Path, &Path),
    version: &str,
    arch: Arch,
    text: &str,
    tested: Option<&(String, String)>,
) -> Result<Vec<Finding>> {
    let name = archive_name(version, arch);
    let folder = archive_dir(version, arch);
    let at = |file: &str, m: String| in_archive(&name, file, &m);
    let path = arg(&dir.join(&name))?;
    let mut out = listing(runner, &path, &name, &folder)?;
    if !out.is_empty() {
        return Ok(out);
    }
    let n = SCRATCH.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("fort-verify-{}-{n}", std::process::id()));
    // A folder left by an earlier run is removed; one that cannot be removed refuses below.
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir(&tmp).map_err(XtaskError::io(&tmp))?;
    let call = Call::new(
        "tar",
        [
            "-xzf",
            path.as_str(),
            "--no-same-owner",
            "--no-same-permissions",
            "-C",
        ],
    )
    .args([arg(&tmp)?]);
    if !runner.run(&call)?.ok {
        out.push(at("", "cannot be unpacked".to_owned()));
    }
    for file in ARCHIVE_FILES {
        let unpacked = tmp.join(&folder).join(file);
        let regular = fs::symlink_metadata(&unpacked).is_ok_and(|m| m.is_file());
        let Some(bytes) = regular.then(|| fs::read(&unpacked).ok()).flatten() else {
            out.push(at(file, "missing or not a regular file".to_owned()));
            continue;
        };
        match file {
            "release.toml" if bytes != text.as_bytes() => {
                out.push(at(
                    file,
                    "differs from the top-level release.toml".to_owned(),
                ));
            }
            _ if licence::FILES.contains(&file) => match licence::read(root, file) {
                Ok(ours) if ours == bytes => {}
                Ok(_) => out.push(at(file, "differs from the checkout's file".to_owned())),
                Err(f) => out.push(f),
            },
            "fort" | "fortd" => {
                out.extend(check_built(&format!("{name}/{file}"), &bytes, arch, text));
                let want = tested.map(|(fort, fortd)| if file == "fort" { fort } else { fortd });
                if want.is_some_and(|w| *w != sums::sha256_hex(&bytes)) {
                    out.push(at(
                        file,
                        "is not the binary the release run's e2e gates tested".to_owned(),
                    ));
                }
            }
            _ => {}
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    Ok(out)
}
