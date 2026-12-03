//! S05 (Fort binaries) and S06 (the OpenShell gateway, design/11 §3.4). A copy is checked
//! against its source (D5); the gateway tarball is checked against the manifest **before**
//! `tar` sees it (OPS-006), and only `openshell-gateway` is extracted, into a private temp
//! directory, so a mismatch leaves `releases/` untouched. Links change by atomic rename.

use std::fs::{self, DirBuilder, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fort_config::manifest::Arch;
use sha2::{Digest, Sha256};

use super::super::fsops::{Change, Group, Planned, User};
use super::super::keys::{
    Backup, Ids, Layout, commit, fix_meta, hex, io_err, sync_dir, write_temp,
};
use super::super::sys::{Cmd, Sys, bin, must};
use super::{UpCtx, UpError, UpOptions};

/// The gateway download's deadline.
const DOWNLOAD_DEADLINE: Duration = Duration::from_mins(5);
/// The largest tarball `curl` accepts.
const MAX_TARBALL: &str = "536870912";
/// `tar`'s deadline.
const TAR_DEADLINE: Duration = Duration::from_mins(1);
/// The member extracted from the tarball.
const GATEWAY_BIN: &str = "openshell-gateway";

/// What a binary step changed, for the pending restarts and `install.json`.
#[derive(Debug, Default)]
pub(crate) struct Installed {
    /// The step's items.
    pub(crate) items: Vec<Planned>,
    /// Whether a binary changed (the service restarts).
    pub(crate) changed: bool,
    /// `(absolute path, "sha256:<hex>")` of each installed binary.
    pub(crate) hashes: Vec<(String, String)>,
    /// A dry run cannot know a binary's digest: the real run would fetch and verify a tarball
    /// first (the installed gateway is missing or not trusted).
    pub(crate) hash_unknown: bool,
}

fn item(path: &str, change: Change, mode: u32) -> Planned {
    Planned {
        path: path.to_owned(),
        change,
        user: User::Root,
        group: Group::Root,
        mode,
    }
}

/// SHA-256 of a file, streamed.
pub(crate) fn sha256_file(path: &Path) -> Result<String, UpError> {
    let mut f = File::open(path).map_err(io_err(path))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(io_err(path))?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
}

/// A root-owned 0755 directory; parents first, existing ones repaired.
fn ensure_dir(path: &Path, root: Ids) -> Result<(), UpError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(UpError::Failed(format!(
                "{} is not a directory",
                path.display()
            )));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                ensure_dir(parent, root)?;
            }
            DirBuilder::new().create(path).map_err(io_err(path))?;
        }
        Err(e) => return Err(io_err(path)(e).into()),
    }
    // Set outright, not through `DirBuilder::mode`, which the umask narrows: the service users
    // must be able to reach their binaries, on a new directory and on an existing one.
    fix_meta(path, root, 0o755)?;
    Ok(())
}

/// Whether `dst` is a regular file with mode 0755 (and owned by `root`, when known).
fn meta_ok(dst: &Path, root: Option<Ids>) -> Result<bool, UpError> {
    let m = fs::symlink_metadata(dst).map_err(io_err(dst))?;
    let owner = root.is_none_or(|r| (m.uid(), m.gid()) == (r.uid, r.gid));
    Ok(m.is_file() && m.mode() & 0o7777 == 0o755 && owner)
}

/// A binary's `<ver>/bin` and `<ver>` directories, root 0755, also when the binary is reused.
fn release_dirs(dst: &Path, root: Ids) -> Result<(), UpError> {
    let bin = parent(dst)?;
    ensure_dir(bin, root)?;
    ensure_dir(parent(bin)?, root)
}

/// What [`install_copy`] would do: skip when the destination already has the source's digest
/// and its owner and mode; fix-perms when only those differ.
fn plan_copy(src_sha: &str, dst: &Path, root: Option<Ids>) -> Result<Change, UpError> {
    match fs::symlink_metadata(dst) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Change::Create),
        Err(e) => Err(io_err(dst)(e).into()),
        Ok(_) if sha256_file(dst)? != src_sha => Ok(Change::Update { diff: None }),
        Ok(_) if meta_ok(dst, root)? => Ok(Change::Skip),
        Ok(_) => Ok(Change::FixPerms),
    }
}

/// Copies `bytes` (whose digest is `sha`) to `dst` 0755 root through a temp file, which must
/// read back with the same digest before it is renamed into place. A replaced binary is backed
/// up first; same bytes only get their owner and mode fixed.
fn install_copy(
    bytes: &[u8],
    sha: &str,
    dst: &Path,
    backup: &Backup<'_>,
) -> Result<Change, UpError> {
    let root = backup.owner;
    let change = plan_copy(sha, dst, Some(root))?;
    match change {
        Change::Skip => return Ok(change),
        Change::FixPerms => {
            fix_meta(dst, root, 0o755)?;
            return Ok(change);
        }
        Change::Update { .. } => backup.save(dst)?,
        Change::Create => {}
        Change::Remove => {
            return Err(UpError::Failed(format!(
                "{}: unexpected removal planned for a binary",
                dst.display()
            )));
        }
    }
    let tmp = write_temp(dst, bytes, root, 0o755)?;
    if sha256_file(&tmp)? != sha {
        let _ = fs::remove_file(&tmp);
        return Err(UpError::Failed(format!(
            "{}: the copy does not match its source",
            dst.display()
        )));
    }
    commit(&tmp, dst)?;
    Ok(change)
}

/// What [`swap_link`] would do: a regular file there is replaced (after a backup); anything
/// else that is not a link refuses.
pub(crate) fn plan_link(path: &Path, target: &str) -> Result<Change, UpError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Change::Create),
        Err(e) => Err(io_err(path)(e).into()),
        Ok(m) if m.is_file() => Ok(Change::Update { diff: None }),
        Ok(m) if !m.file_type().is_symlink() => Err(UpError::Failed(format!(
            "{} exists and is not a link; move it away and rerun",
            path.display()
        ))),
        Ok(_) => {
            let now = fs::read_link(path).map_err(io_err(path))?;
            Ok(if now == Path::new(target) {
                Change::Skip
            } else {
                Change::Update { diff: None }
            })
        }
    }
}

/// Points `path` at `target`: a new link at a temp name, then `rename` over `path`, so the
/// link is never missing. A regular file there is backed up first.
pub(crate) fn swap_link(path: &Path, target: &str, backup: &Backup<'_>) -> Result<Change, UpError> {
    let change = plan_link(path, target)?;
    if change == Change::Skip {
        return Ok(change);
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        backup.save(path)?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| UpError::Failed(format!("{} has no name", path.display())))?
        .to_string_lossy();
    let suffix = getrandom::u64().map_err(|_| super::super::keys::OpsError::Random)?;
    let tmp = path.with_file_name(format!(".{name}.link-{suffix:016x}"));
    symlink(target, &tmp).map_err(io_err(&tmp))?;
    commit(&tmp, path)?;
    Ok(change)
}

fn parent(path: &Path) -> Result<&Path, UpError> {
    path.parent()
        .ok_or_else(|| UpError::Failed(format!("{} has no parent", path.display())))
}

/// S05: `fort` and `fortd` into `/opt/fort/releases/<ver>/bin`, then the links.
pub(crate) fn fort_binaries(
    ctx: &UpCtx<'_>,
    backup: Option<&Backup<'_>>,
) -> Result<Installed, UpError> {
    let ver = &ctx.manifest.fort_version;
    let rel = format!("/opt/fort/releases/{ver}/bin");
    let mut out = Installed::default();
    for name in ["fort", "fortd"] {
        let src = ctx.bin_dir.join(name);
        let sha = sha256_file(&src).map_err(|_| {
            UpError::Failed(format!(
                "{} not found beside the running fort",
                src.display()
            ))
        })?;
        let abs = format!("{rel}/{name}");
        let dst = ctx.layout.path(&abs);
        let change = match backup {
            None => plan_copy(&sha, &dst, None)?,
            Some(b) => {
                release_dirs(&dst, b.owner)?;
                let bytes = fs::read(&src).map_err(io_err(&src))?;
                install_copy(&bytes, &sha, &dst, b)?
            }
        };
        out.changed |= name == "fortd" && matches!(change, Change::Create | Change::Update { .. });
        out.items.push(item(&abs, change, 0o755));
        out.hashes.push((abs, format!("sha256:{sha}")));
    }
    let links = [
        ("/opt/fort/current", format!("releases/{ver}")),
        (
            "/usr/local/bin/fort",
            "/opt/fort/current/bin/fort".to_owned(),
        ),
        (
            "/usr/local/bin/fortd",
            "/opt/fort/current/bin/fortd".to_owned(),
        ),
    ];
    out.items.extend(links_step(&ctx.layout, &links, backup)?);
    out.changed |= out.items.get(2).is_some_and(|i| i.change != Change::Skip);
    Ok(out)
}

fn links_step(
    layout: &Layout,
    links: &[(&str, String)],
    backup: Option<&Backup<'_>>,
) -> Result<Vec<Planned>, UpError> {
    links
        .iter()
        .map(|(abs, target)| {
            let path = layout.path(abs);
            let change = match backup {
                None => plan_link(&path, target)?,
                Some(b) => {
                    ensure_dir(parent(&path)?, b.owner)?;
                    let c = swap_link(&path, target, b)?;
                    sync_dir(parent(&path)?)?;
                    c
                }
            };
            Ok(item(abs, change, 0))
        })
        .collect()
}

/// This host's architecture (`uname -m`).
fn arch(sys: &dyn Sys) -> Result<Arch, UpError> {
    let out = must(sys, &Cmd::read(bin::UNAME, &["-m"]))?;
    match out.stdout.trim() {
        "x86_64" => Ok(Arch::X86_64),
        "aarch64" | "arm64" => Ok(Arch::Aarch64),
        other => Err(UpError::Failed(format!("unsupported architecture {other}"))),
    }
}

/// A private 0700 directory for the download and the extraction; removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, UpError> {
        let suffix = getrandom::u64().map_err(|_| super::super::keys::OpsError::Random)?;
        let dir = std::env::temp_dir().join(format!("fort-up-{suffix:016x}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(io_err(&dir))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// S06. The installed binary is trusted again only while its digest equals the one the last
/// run recorded; otherwise the tarball is fetched and verified anew.
pub(crate) fn gateway(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    recorded: Option<&str>,
    backup: Option<&Backup<'_>>,
) -> Result<Installed, UpError> {
    let ver = &ctx.manifest.openshell.version;
    let abs = format!("/opt/openshell/releases/{ver}/bin/{GATEWAY_BIN}");
    let dst = ctx.layout.path(&abs);
    let present = match fs::symlink_metadata(&dst) {
        Ok(_) => Some(format!("sha256:{}", sha256_file(&dst)?)),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(&dst)(e).into()),
    };
    let current = ("/opt/openshell/current", format!("releases/{ver}"));
    let trusted = present.is_some() && present.as_deref() == recorded;
    let mut out = Installed::default();
    let change = match (trusted, backup) {
        (true, None) if meta_ok(&dst, None)? => Change::Skip,
        (true, None) => Change::FixPerms,
        (true, Some(b)) => {
            release_dirs(&dst, b.owner)?;
            if fix_meta(&dst, b.owner, 0o755)? {
                Change::FixPerms
            } else {
                Change::Skip
            }
        }
        (false, None) if present.is_some() => Change::Update { diff: None },
        (false, None) => Change::Create,
        (false, Some(b)) => {
            let scratch = Scratch::new()?;
            let bin = fetch_verified(ctx, opts, &scratch)?;
            release_dirs(&dst, b.owner)?;
            let bytes = fs::read(&bin).map_err(io_err(&bin))?;
            let sha = hex(&Sha256::digest(&bytes));
            install_copy(&bytes, &sha, &dst, b)?
        }
    };
    out.changed = matches!(change, Change::Create | Change::Update { .. });
    out.items.push(item(&abs, change, 0o755));
    if backup.is_some() {
        out.hashes
            .push((abs, format!("sha256:{}", sha256_file(&dst)?)));
    } else if trusted && let Some(digest) = present {
        // A trusted file stays as it is, so its digest is what the record will hold.
        out.hashes.push((abs, digest));
    } else {
        out.hash_unknown = true;
    }
    let links = links_step(&ctx.layout, &[current], backup)?;
    out.changed |= links.iter().any(|i| i.change != Change::Skip);
    out.items.extend(links);
    Ok(out)
}

/// The tarball (downloaded, or `--openshell-tarball`), its digest checked in-process against the
/// manifest, then only `openshell-gateway` extracted into `scratch`.
fn fetch_verified(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    scratch: &Scratch,
) -> Result<PathBuf, UpError> {
    let artifact = ctx.manifest.gateway(arch(ctx.sys)?);
    let tarball = if let Some(p) = &opts.openshell_tarball {
        // A private copy: the bytes hashed below are exactly the bytes `tar` reads, whatever
        // happens to the operator's file meanwhile.
        let t = scratch.0.join("gateway.tar.gz");
        fs::copy(p, &t).map_err(io_err(p))?;
        t
    } else {
        let t = scratch.0.join("gateway.tar.gz");
        let t_s = t.to_string_lossy();
        let args = [
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--max-filesize",
            MAX_TARBALL,
            "--output",
            &t_s,
            &artifact.url,
        ];
        must(
            ctx.sys,
            &Cmd::with_deadline(bin::CURL, &args, DOWNLOAD_DEADLINE),
        )?;
        t
    };
    let got = sha256_file(&tarball)?;
    if got != artifact.sha256.to_string() {
        return Err(UpError::Failed(format!(
            "the OpenShell gateway tarball does not match the release manifest (sha256 {got}); \
             nothing was installed (OPS-006)"
        )));
    }
    let into = scratch.0.join("x");
    DirBuilder::new()
        .mode(0o700)
        .create(&into)
        .map_err(io_err(&into))?;
    let (t_s, into_s) = (tarball.to_string_lossy(), into.to_string_lossy());
    let args = ["-xzf", &t_s, "-C", &into_s, "--no-same-owner", GATEWAY_BIN];
    must(ctx.sys, &Cmd::with_deadline(bin::TAR, &args, TAR_DEADLINE))?;
    let bin = into.join(GATEWAY_BIN);
    match fs::symlink_metadata(&bin) {
        Ok(m) if m.is_file() => Ok(bin),
        _ => Err(UpError::Failed(format!(
            "the gateway tarball has no regular file {GATEWAY_BIN}"
        ))),
    }
}

#[cfg(test)]
#[path = "bins_tests.rs"]
mod tests;
