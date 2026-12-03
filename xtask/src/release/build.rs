//! `cargo xtask release build --target <triple> --out <dir>`: the static `fort` and `fortd` for one
//! architecture, checked before they leave the runner.
//!
//! The target comes from [`TARGETS`] only. A static-glibc fallback for one architecture is a
//! change to that table, decided in the PR and named in the owner brief (decision 4); a failed
//! build never switches targets.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::exec::{self, Call, Runner, arg, refuse};
use super::{features, licence, manifest, markers, notices, npm, sbom, tags};
use crate::report::{Finding, Result, XtaskError};

/// A release architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Arch {
    /// `x86_64`.
    X86_64,
    /// `aarch64` (arm64).
    Aarch64,
}

/// The release target of each architecture.
pub const TARGETS: [(Arch, &str); 2] = [
    (Arch::X86_64, "x86_64-unknown-linux-musl"),
    (Arch::Aarch64, "aarch64-unknown-linux-musl"),
];

/// The binaries a release ships.
pub const BINARIES: [&str; 2] = ["fort", "fortd"];

impl Arch {
    /// Both architectures.
    pub const ALL: [Self; 2] = [Self::X86_64, Self::Aarch64];

    /// `x86_64` or `aarch64`.
    pub fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }

    /// Its release target triple.
    pub fn triple(self) -> &'static str {
        match self {
            Self::X86_64 => TARGETS[0].1,
            Self::Aarch64 => TARGETS[1].1,
        }
    }

    /// The ELF `e_machine` of its binaries.
    pub fn machine(self) -> u16 {
        match self {
            Self::X86_64 => 62,
            Self::Aarch64 => 183,
        }
    }

    /// `x86_64`, `aarch64` or `arm64`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// The architecture whose [`TARGETS`] entry is `triple`; any other triple is refused.
    pub fn from_triple(triple: &str) -> Option<Self> {
        TARGETS.iter().find(|(_, t)| *t == triple).map(|(a, _)| *a)
    }
}

/// The checks that need no network: the tag rule (when a tag is given), the manifest pins, no
/// `testkit-endpoints` for either target, and the escape markers in the source.
pub fn preflight_static(
    runner: &dyn Runner,
    root: &Path,
    tag: Option<&str>,
) -> Result<Vec<Finding>> {
    let text = manifest::embedded(root)?;
    let mut out = manifest::check_pinned(&text);
    if let Some(tag) = tag {
        let version = manifest::read(&text).map(|p| p.fort_version);
        let checked = tags::parse_tag(tag).and_then(|t| tags::check_version(&t, &version?));
        if let Err(e) = checked {
            out.push(Finding::new("RELEASE", e));
        }
    }
    for (_, target) in TARGETS {
        out.extend(features::check_no_testkit(
            runner, root, &BINARIES, target, false,
        )?);
    }
    out.extend(markers::source_markers(root)?);
    out.extend(licence::check(root));
    Ok(out)
}

/// `cargo build --release --locked` of `packages` for `target`, with xtask's own flags
/// ([`markers::owned_env`]) and no `--features`.
pub fn cargo_build(
    root: &Path,
    target: &str,
    target_dir: &Path,
    packages: &[&str],
    owned: &[(String, String)],
) -> Result<Call> {
    let mut call = Call::new(
        "cargo",
        ["build", "--release", "--locked", "--target", target],
    )
    .args(["--target-dir".to_owned(), arg(target_dir)?])
    .cwd(&arg(root)?);
    for package in packages {
        call = call.args(["-p", package]);
    }
    for key in markers::CALLER_ENV {
        call = call.env_remove(key);
    }
    for (key, value) in owned {
        call = call.env(key, value);
    }
    let cc = format!("CC_{}", target.replace('-', "_"));
    Ok(call
        .env("CARGO_PROFILE_RELEASE_STRIP", "symbols")
        .env("CARGO_PROFILE_RELEASE_LTO", "thin")
        .env(&cc, "musl-gcc"))
}

/// The checks every shipped binary passes: static for `arch`, no escape marker, and the
/// checkout's `EMBEDDED` byte for byte.
pub fn check_built(name: &str, bytes: &[u8], arch: Arch, embedded: &str) -> Vec<Finding> {
    let mut out = super::elf::check(name, bytes, arch);
    out.extend(markers::check_binary(name, bytes));
    if !contains(bytes, embedded.as_bytes()) {
        out.push(
            Finding::new("OPS-006", "does not embed the checkout's EMBEDDED manifest").at(name),
        );
    }
    out
}

/// The built console's shell, which `fortd` must embed byte for byte (design/17 §2.5).
pub const CONSOLE_INDEX: &str = "console/dist/index.html";

/// Refuses a `fortd` that does not embed `index`, the `console/dist/index.html` this build made:
/// one built without the console serves only the "console not built" page.
pub fn check_console(name: &str, bytes: &[u8], index: &[u8]) -> Vec<Finding> {
    if contains(bytes, index) {
        Vec::new()
    } else {
        vec![
            Finding::new(
                "M20a",
                format!("does not embed the built console ({CONSOLE_INDEX})"),
            )
            .at(name),
        ]
    }
}

/// Whether `needle` occurs in `hay`.
pub fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn cargo_home(env: &BTreeMap<String, String>) -> Result<String> {
    if let Some(home) = env.get("CARGO_HOME") {
        return Ok(home.clone());
    }
    env.get("HOME")
        .map(|h| format!("{h}/.cargo"))
        .ok_or_else(|| refuse("build", "neither CARGO_HOME nor HOME is set"))
}

/// Builds and checks both binaries for `target` into `out`, with the manifest, the notices and
/// the SBOM beside them. `env` is the caller's environment.
pub fn build(
    runner: &dyn Runner,
    root: &Path,
    target: &str,
    out: &Path,
    env: &BTreeMap<String, String>,
) -> Result<Vec<Finding>> {
    let arch = Arch::from_triple(target)
        .ok_or_else(|| refuse("build", format!("{target} is not a release target")))?;
    let home = cargo_home(env)?;
    let owned = match markers::owned_env(env, &arg(root)?, &home) {
        Ok(owned) => owned,
        Err(findings) => return Ok(findings),
    };
    let mut found = markers::check_config(&markers::config_files(root, &home))?;
    found.extend(preflight_static(runner, root, None)?);
    if !found.is_empty() {
        return Ok(found);
    }
    // design/17 §2.5: release builds make `console/dist` first, so fortd embeds the console.
    let console = Call::new("cargo", ["xtask", "console", "build"]).cwd(&arg(root)?);
    exec::checked(runner, &console)?;
    let index_path = root.join(CONSOLE_INDEX);
    let index = fs::read(&index_path).map_err(|_| {
        refuse(
            "build",
            format!("`cargo xtask console build` left no {CONSOLE_INDEX}"),
        )
    })?;
    exec::checked(runner, &Call::new("rustup", ["target", "add", target]))?;
    let target_dir = root.join("target/fort-release");
    exec::checked(
        runner,
        &cargo_build(root, target, &target_dir, &BINARIES, &owned)?,
    )?;
    let text = manifest::embedded(root)?;
    fs::create_dir_all(out).map_err(XtaskError::io(out))?;
    for name in BINARIES {
        let built = target_dir.join(target).join("release").join(name);
        let bytes = fs::read(&built).map_err(XtaskError::io(&built))?;
        found.extend(check_built(name, &bytes, arch, &text));
        if name == "fortd" {
            found.extend(check_console(name, &bytes, &index));
        }
        write_executable(&out.join(name), &bytes)?;
    }
    write(&out.join("release.toml"), text.as_bytes())?;
    let mut crates = sbom::gather(runner, root, &BINARIES, target, false)?;
    // fortd embeds console/dist: its npm packages ship too.
    crates.extend(npm::gather(runner, root)?);
    match notices::render(&crates, &root.join(notices::LICENCE_TEXTS)) {
        Ok(text) => write(&out.join(notices::FILE), text.as_bytes())?,
        Err(refused) => found.extend(refused),
    }
    // SPA-655: Fort's own licence files ship in each archive, beside the third-party notices.
    found.extend(licence::copy(root, out)?);
    let pinned = manifest::read(&text).map_err(|e| refuse("build", e))?;
    let meta = sbom::meta(runner, root, &pinned, target)?;
    let bom = sbom::render(&meta, &crates, &pinned, arch)?;
    let name = super::assemble::sbom_name(&pinned.fort_version, arch);
    write(&out.join(name), bom.as_bytes())?;
    Ok(found)
}

fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(XtaskError::io(path))
}

/// Writes a shipped binary with mode 0755: `fs::write` alone makes it non-executable.
pub fn write_executable(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(XtaskError::io(path))
}

/// Whether `path` is executable by its owner, its group and everyone else.
pub fn is_executable(path: &Path) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = fs::metadata(path).map_err(XtaskError::io(path))?;
    Ok(meta.is_file() && meta.permissions().mode() & 0o111 == 0o111)
}
