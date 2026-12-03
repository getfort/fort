//! `cargo xtask release assemble --tag <tag> --in <dist> --out <dir>`: the release layout from both
//! architectures' `release build` output.
//!
//! ```text
//! fort-<v>-<arch>-linux.tar.gz   fort-<v>-<arch>-linux/{fort,fortd,release.toml,LICENSE,LICENSE-TRIAL,
//!                                COMMERCIAL-LICENSE.md,THIRD-PARTY-NOTICES.txt}
//! release.toml                   byte-equal to the checkout's EMBEDDED, and to both binaries' copy
//! sbom-<v>-<arch>.cdx.json       CycloneDX 1.5
//! install.sh                     rendered: version, public key, base URL
//! RELEASE-NOTES.md               the supported providers (Vertex held back while L-I9 is blocked)
//! SHA256SUMS                     every file above, sorted; signed later as SHA256SUMS.minisig
//! ```
//!
//! It needs every suite's accepted e2e result in `<dist>/gates/` ([`notes::gates`]). The archives
//! need GNU tar (`--sort`, `--mtime`, owner normalisation), so assemble refuses on any
//! host but Linux.

use std::fs;
use std::path::Path;

use super::build::{Arch, BINARIES, is_executable, write_executable};
use super::exec::{self, Call, Runner, arg, refuse};
use super::licence;
use super::{manifest, notes, notices, sums, tags};
use crate::report::{Finding, Result, XtaskError};

/// The files in each archive's folder.
pub const ARCHIVE_FILES: [&str; 7] = [
    "fort",
    "fortd",
    "release.toml",
    licence::FILES[0],
    licence::FILES[1],
    licence::FILES[2],
    notices::FILE,
];

/// Where the rendered `install.sh` downloads from by default (owner question 2, answer a: the
/// GitHub release of the tag).
pub const BASE_URL: &str = "https://github.com/getfort/fort/releases/download";

/// The `install.sh` template at the repository root (phase 2 writes it).
pub const INSTALL_TEMPLATE: &str = "install.sh";

/// `fort-<v>-<arch>-linux`.
pub fn archive_dir(version: &str, arch: Arch) -> String {
    format!("fort-{version}-{}-linux", arch.name())
}

/// `fort-<v>-<arch>-linux.tar.gz`.
pub fn archive_name(version: &str, arch: Arch) -> String {
    format!("{}.tar.gz", archive_dir(version, arch))
}

/// `sbom-<v>-<arch>.cdx.json`.
pub fn sbom_name(version: &str, arch: Arch) -> String {
    format!("sbom-{version}-{}.cdx.json", arch.name())
}

/// Every file `SHA256SUMS` lists, sorted.
pub fn layout(version: &str) -> Vec<String> {
    let mut out: Vec<String> = Arch::ALL
        .iter()
        .flat_map(|a| [archive_name(version, *a), sbom_name(version, *a)])
        .chain(["release.toml", "install.sh", notes::FILE].map(str::to_owned))
        .collect();
    out.sort();
    out
}

/// Renders `install.sh`; a placeholder left over refuses.
pub fn render_install(
    template: &str,
    version: &str,
    pubkey: &str,
    base_url: &str,
) -> std::result::Result<String, Vec<Finding>> {
    let text = template
        .replace("__FORT_VERSION__", version)
        .replace("__FORT_PUBKEY__", pubkey)
        .replace("__FORT_BASE_URL__", base_url);
    let left: Vec<Finding> = placeholders(&text)
        .into_iter()
        .map(|p| {
            Finding::new("RELEASE", format!("placeholder `{p}` left after rendering"))
                .at("install.sh")
        })
        .collect();
    if left.is_empty() { Ok(text) } else { Err(left) }
}

fn placeholders(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("__") {
        let rest = text.get(at + 2..).unwrap_or("");
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_uppercase() || *c == '_')
            .collect();
        let name = name.trim_end_matches('_');
        if !name.is_empty() && rest.get(name.len()..).is_some_and(|r| r.starts_with("__")) {
            out.push(format!("__{name}__"));
        }
    }
    out.dedup();
    out
}

fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(XtaskError::io(path))
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(XtaskError::io(path))
}

/// Checks one architecture's build output and stages its archive folder.
fn stage(
    root: &Path,
    dist: &Path,
    stage_dir: &Path,
    version: &str,
    arch: Arch,
    text: &str,
) -> Result<Vec<Finding>> {
    let from = dist.join(arch.name());
    let mut out = Vec::new();
    let expected: Vec<String> = ARCHIVE_FILES
        .iter()
        .map(|f| (*f).to_owned())
        .chain([sbom_name(version, arch)])
        .collect();
    for entry in fs::read_dir(&from).map_err(XtaskError::io(&from))? {
        let name = entry
            .map_err(XtaskError::io(&from))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        if !expected.contains(&name) {
            out.push(
                Finding::new("RELEASE", "unexpected file in the build output")
                    .at(format!("{}/{name}", arch.name())),
            );
        }
    }
    let toml = read(&from.join("release.toml"))?;
    if toml != text.as_bytes() {
        out.push(
            Finding::new("OPS-006", "differs from the checkout's EMBEDDED")
                .at(format!("{}/release.toml", arch.name())),
        );
    }
    let folder = stage_dir.join(archive_dir(version, arch));
    fs::create_dir_all(&folder).map_err(XtaskError::io(&folder))?;
    for name in ARCHIVE_FILES {
        let (built, staged) = (from.join(name), folder.join(name));
        if licence::FILES.contains(&name) {
            // SPA-655: Fort's own licences ship byte for byte as the checkout has them.
            let bytes = read(&built)?;
            match licence::read(root, name) {
                Ok(ours) if ours == bytes => write(&staged, &bytes)?,
                Ok(_) => out.push(
                    Finding::new("RELEASE", "differs from the checkout's file")
                        .at(format!("{}/{name}", arch.name())),
                ),
                Err(f) => out.push(f),
            }
        } else if !BINARIES.contains(&name) {
            write(&staged, &read(&built)?)?;
        } else if is_executable(&built)? {
            write_executable(&staged, &read(&built)?)?;
        } else {
            let m = "is not executable (mode 0755): the build output must run as shipped";
            out.push(Finding::new("RELEASE", m).at(format!("{}/{name}", arch.name())));
        }
    }
    Ok(out)
}

/// The GNU tar call that packs `stage/<dir>` into `archive`, owner-normalised and dated `epoch`.
pub fn tar_call(stage_dir: &Path, dir: &str, archive: &Path, epoch: &str) -> Result<Call> {
    Ok(Call::new(
        "tar",
        [
            "--sort=name",
            "--format=gnu",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
        ],
    )
    .args([
        format!("--mtime=@{epoch}"),
        "-I".to_owned(),
        "gzip -n".to_owned(),
    ])
    .args([
        "-cf".to_owned(),
        arg(archive)?,
        "-C".to_owned(),
        arg(stage_dir)?,
        dir.to_owned(),
    ]))
}

/// The manifest pins and the tag rule.
fn ready(text: &str, tag: &str) -> Vec<Finding> {
    let mut found = manifest::check_pinned(text);
    let version = manifest::read(text).map(|p| p.fort_version);
    if let Err(e) = tags::parse_tag(tag).and_then(|t| tags::check_version(&t, &version?)) {
        found.push(Finding::new("RELEASE", e));
    }
    found
}

/// The commit time, `SOURCE_DATE_EPOCH` for the archives.
fn commit_epoch(runner: &dyn Runner, root: &Path) -> Result<String> {
    let root = arg(root)?;
    let call = Call::new("git", ["-C", root.as_str(), "log", "-1", "--format=%ct"]);
    let epoch = exec::text(runner, &call)?.trim().to_owned();
    if epoch.is_empty() || !epoch.bytes().all(|b| b.is_ascii_digit()) {
        return Err(refuse(
            "assemble",
            format!("commit time `{epoch}` is not a number"),
        ));
    }
    Ok(epoch)
}

/// Writes the release layout into `out` (which must not exist yet).
pub fn assemble(
    runner: &dyn Runner,
    root: &Path,
    tag: &str,
    dist: &Path,
    out: &Path,
    host_os: &str,
) -> Result<Vec<Finding>> {
    if host_os != "linux" {
        return Err(refuse(
            "assemble",
            format!("needs GNU tar on Linux, not {host_os}"),
        ));
    }
    if out.exists() {
        return Err(refuse(
            "assemble",
            format!("{} already exists", out.display()),
        ));
    }
    let text = manifest::embedded(root)?;
    let mut found = ready(&text, tag);
    if !found.is_empty() {
        return Ok(found);
    }
    let (gated, vertex_blocked) = notes::gates(dist, &text)?;
    if !gated.is_empty() {
        return Ok(gated);
    }
    let pinned = manifest::read(&text).map_err(|e| refuse("assemble", e))?;
    let release_notes = notes::render(&pinned.fort_version, vertex_blocked);
    found.extend(notes::check_vertex(root, &release_notes, vertex_blocked)?);
    let pubkey = pinned
        .pubkey
        .clone()
        .ok_or_else(|| refuse("assemble", "no signing key"))?;
    let version = pinned.fort_version.clone();
    let stage_dir = out.join(".stage");
    let epoch = commit_epoch(runner, root)?;
    for arch in Arch::ALL {
        found.extend(stage(root, dist, &stage_dir, &version, arch, &text)?);
        let sbom = sbom_name(&version, arch);
        write(
            &out.join(&sbom),
            &read(&dist.join(arch.name()).join(&sbom))?,
        )?;
        let call = tar_call(
            &stage_dir,
            &archive_dir(&version, arch),
            &out.join(archive_name(&version, arch)),
            &epoch,
        )?;
        exec::checked(runner, &call)?;
    }
    fs::remove_dir_all(&stage_dir).map_err(XtaskError::io(&stage_dir))?;
    write(&out.join("release.toml"), text.as_bytes())?;
    write(&out.join(notes::FILE), release_notes.as_bytes())?;
    let template = crate::fsutil::read(&root.join(INSTALL_TEMPLATE))?;
    match render_install(&template, &version, &pubkey, &format!("{BASE_URL}/{tag}")) {
        Ok(script) => write(&out.join("install.sh"), script.as_bytes())?,
        Err(left) => found.extend(left),
    }
    if found.is_empty() {
        sums::write(out, &layout(&version))?;
    }
    Ok(found)
}
