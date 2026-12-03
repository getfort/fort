//! `cargo xtask release <action>` (task M20a): static `fort` and `fortd` for `x86_64` and arm64, the
//! release layout with its manifest, SBOMs, notices, `install.sh` and signed `SHA256SUMS`, and the
//! checks that refuse a release which is not exactly what the checkout pins.
//!
//! Every step fails closed: a parse error, a missing file or a tool failure refuses the release.
//! External tools run through [`exec::Runner`], so the tests use fakes.
//!
//! The e2e suites run on the shipped binaries through M20a2's `FORT_E2E_BIN_DIR` staging
//! (`e2e/stage.rs`), and `e2e-result` decides whether each run counts as its suite's gate. A tag
//! is built, signed and published only from a commit on main with main's signing key, and a draft
//! is signed and published only when it is exactly what a successful run assembled and tested
//! ([`trust`]).

pub mod assemble;
pub mod build;
pub mod e2e_result;
pub mod elf;
pub mod exec;
pub mod fallback;
pub mod features;
pub mod licence;
pub mod live;
pub mod manifest;
pub mod markers;
pub mod notes;
pub mod notices;
pub mod npm;
pub mod probe;
pub mod runtime;
pub mod sbom;
pub mod sign;
pub mod sums;
pub mod supervisor_proof;
pub mod tags;
pub mod trust;
pub mod verify;
pub mod workflow;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use self::build::Arch;
use self::exec::{System, refuse};
use crate::fsutil;
use crate::report::{Finding, Result};

/// What `cargo xtask release` does.
#[derive(Debug, Clone, PartialEq, Eq, clap::Subcommand)]
pub enum Action {
    /// The tag rule, the manifest pins, no testkit feature, the escape markers, the probe image.
    Preflight {
        /// The pushed tag (`v<x.y.z>` or `v<x.y.z>-rc[.N]`).
        #[arg(long)]
        tag: String,
    },
    /// Build and check the static `fort` and `fortd` for one release target.
    Build {
        /// `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`.
        #[arg(long)]
        target: String,
        /// The output folder (`dist/<arch>`).
        #[arg(long)]
        out: PathBuf,
    },
    /// Write the release layout from both architectures' build output (Linux only).
    Assemble {
        /// The pushed tag.
        #[arg(long)]
        tag: String,
        /// The folder holding `x86_64/` and `aarch64/`.
        #[arg(long = "in")]
        input: PathBuf,
        /// The release folder (must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a release folder against this checkout, or (`--live`) every pinned artefact.
    Verify {
        /// The release folder (not with `--live`).
        #[arg(required_unless_present = "live", conflicts_with = "live")]
        dir: Option<PathBuf>,
        /// Everything but the signature.
        #[arg(long, conflicts_with = "signature_only")]
        unsigned: bool,
        /// Only the signature.
        #[arg(long)]
        signature_only: bool,
        /// A public-key file instead of this checkout's `[signing]` key.
        #[arg(long)]
        trusted_key: Option<PathBuf>,
        /// Fetch and hash every gateway tarball; inspect and pull every image by digest.
        #[arg(long, requires = "arch")]
        live: bool,
        /// The runner's architecture (with `--live`).
        #[arg(long)]
        arch: Option<String>,
    },
    /// Whether one e2e run on the tag counts as its suite's release gate.
    E2eResult {
        /// The run folder (`target/e2e/<run>`).
        #[arg(long)]
        run: PathBuf,
        /// The shipped binaries (`dist/<arch>`).
        #[arg(long)]
        dist: PathBuf,
        /// The suite's exit code.
        #[arg(long, allow_hyphen_values = true)]
        exit_code: i32,
        /// The gate file to write (`dist/gates/<suite>-<arch>.json`).
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed draft against main and the run that tested it, then publish it.
    Publish {
        /// The tag (never an rc); the checkout must be at it.
        #[arg(long)]
        tag: String,
    },
    /// Sign the draft release of a tag (the owner, on their Mac).
    Sign {
        /// The tag; the checkout must be at it.
        tag: String,
        /// The minisign secret-key file.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Check that the probe image index is this tag's `examples/probe/` (a hard gate).
    ProbeCheck {
        /// The probe reference by digest.
        reference: String,
    },
    /// Check that `fort up --dry-run` resolved every manifest entry.
    DryRunCheck {
        /// The runner's architecture.
        #[arg(long)]
        arch: String,
        /// The saved `fort up --dry-run` output.
        output: PathBuf,
    },
    /// Render `install.sh` with another public key (the CI round trip).
    RenderInstall {
        /// A minisign public-key file.
        #[arg(long)]
        pubkey: PathBuf,
        /// Where the script goes.
        #[arg(long)]
        out: PathBuf,
    },
}

/// Prints the findings; whether there were none.
fn report(step: &str, found: &[Finding]) -> bool {
    for finding in found {
        eprintln!("xtask: release {step}: {finding}");
    }
    if found.is_empty() {
        eprintln!("xtask: release {step}: ok");
    }
    found.is_empty()
}

fn arch(name: &str) -> Result<Arch> {
    Arch::from_name(name).ok_or_else(|| refuse("arch", format!("`{name}` is not x86_64 or arm64")))
}

/// `preflight`: the tag's commit on main with main's key ([`trust::check`]), then
/// [`build::preflight_static`] and the probe image check.
pub fn preflight(runner: &dyn exec::Runner, root: &Path, tag: &str) -> Result<Vec<Finding>> {
    let (_, found) = trust::check(runner, root, "preflight", tag, false)?;
    if !found.is_empty() {
        return Ok(found);
    }
    let mut found = build::preflight_static(runner, root, Some(tag))?;
    if !found.is_empty() {
        return Ok(found);
    }
    let text = manifest::embedded(root)?;
    let pinned = manifest::read(&text).map_err(|e| refuse("preflight", e))?;
    let probe = pinned.images.iter().find(|i| i.key == "fort.images.probe");
    let reference = probe
        .map(manifest::Image::reference)
        .ok_or_else(|| refuse("preflight", "no probe image"))?;
    found.extend(probe::check(runner, root, &reference)?);
    Ok(found)
}

/// `preflight`'s outputs for the workflow (`>> $GITHUB_OUTPUT`): `rc`, and `previous`, the last
/// final release before this tag (empty before the first; API-003).
pub fn outputs(runner: &dyn exec::Runner, root: &Path, tag: &str) -> Result<String> {
    let parsed = tags::parse_tag(tag).map_err(|e| refuse("preflight", e))?;
    let root_arg = exec::arg(root)?;
    let list = exec::Call::new("git", ["-C", root_arg.as_str(), "tag", "--list", "v*"]);
    let all: Vec<String> = exec::text(runner, &list)?
        .lines()
        .map(str::to_owned)
        .collect();
    let previous = tags::previous(&all, tag).unwrap_or_default();
    Ok(format!("rc={}\nprevious={previous}\n", parsed.is_rc()))
}

fn e2e_result(
    root: &Path,
    run: &Path,
    dist: &Path,
    exit_code: i32,
    out: &Path,
) -> Result<Vec<Finding>> {
    let (found, gate) = e2e_result::check(root, run, dist, exit_code)?;
    if let Some(gate) = gate {
        let text =
            serde_json::to_string_pretty(&gate).map_err(|e| refuse("e2e-result", e.to_string()))?;
        std::fs::write(out, text).map_err(crate::report::XtaskError::io(out))?;
    }
    Ok(found)
}

fn preflight_and_outputs(
    runner: &dyn exec::Runner,
    root: &Path,
    tag: &str,
) -> Result<Vec<Finding>> {
    let found = preflight(runner, root, tag)?;
    if found.is_empty() {
        print!("{}", outputs(runner, root, tag)?);
    }
    Ok(found)
}

fn live_check(runner: &dyn exec::Runner, root: &Path, name: &str) -> Result<Vec<Finding>> {
    eprintln!("xtask: release live: on {}", arch(name)?.name());
    let text = manifest::embedded(root)?;
    let tmp = root.join("target/fort-release-live");
    live::check(&text, &live::Curl(runner), runner, &tmp)
}

/// `verify <dir>`, or `verify --live --arch <a>`.
fn verify_action(
    runner: &dyn exec::Runner,
    root: &Path,
    action: Action,
) -> Result<(&'static str, Vec<Finding>)> {
    let Action::Verify {
        dir,
        unsigned,
        signature_only,
        trusted_key,
        live,
        arch,
    } = action
    else {
        return Err(refuse("verify", "not a verify action"));
    };
    if live {
        return Ok((
            "live",
            live_check(runner, root, arch.as_deref().unwrap_or(""))?,
        ));
    }
    let opts = verify::Opts {
        unsigned,
        signature_only,
        trusted_key,
        tested: None,
    };
    let dir = dir.ok_or_else(|| refuse("verify", "no release folder"))?;
    Ok(("verify", verify::verify(runner, root, &dir, &opts)?))
}

/// Runs `action` from the checkout at `root`; whether it passed.
pub fn run(root: &Path, action: Action) -> Result<bool> {
    let runner = System;
    let (step, found) = match action {
        Action::Preflight { tag } => ("preflight", preflight_and_outputs(&runner, root, &tag)?),
        Action::E2eResult {
            run,
            dist,
            exit_code,
            out,
        } => (
            "e2e-result",
            e2e_result(root, &run, &dist, exit_code, &out)?,
        ),
        Action::Build { target, out } => {
            let env: BTreeMap<String, String> = std::env::vars().collect();
            ("build", build::build(&runner, root, &target, &out, &env)?)
        }
        Action::Assemble { tag, input, out } => {
            let os = std::env::consts::OS;
            (
                "assemble",
                assemble::assemble(&runner, root, &tag, &input, &out, os)?,
            )
        }
        verify @ Action::Verify { .. } => verify_action(&runner, root, verify)?,
        Action::Sign { tag, key } => {
            let work = root.join("target/fort-release-sign");
            (
                "sign",
                sign::sign(&runner, root, &tag, key.as_deref(), &work)?,
            )
        }
        Action::Publish { tag } => {
            let work = root.join("target/fort-release-publish");
            ("publish", sign::publish(&runner, root, &tag, &work)?)
        }
        Action::ProbeCheck { reference } => {
            ("probe-check", probe::check(&runner, root, &reference)?)
        }
        Action::DryRunCheck { arch: name, output } => {
            arch(&name)?;
            let text = manifest::embedded(root)?;
            (
                "dry-run-check",
                live::dry_run_check(&text, &fsutil::read(&output)?),
            )
        }
        Action::RenderInstall { pubkey, out } => {
            ("render-install", render_install(root, &pubkey, &out)?)
        }
    };
    Ok(report(step, &found))
}

fn render_install(root: &Path, pubkey: &Path, out: &Path) -> Result<Vec<Finding>> {
    let key = verify::key_file(pubkey)?;
    sums::key_id(&key).map_err(|e| refuse("render-install", e))?;
    let text = manifest::embedded(root)?;
    let version = manifest::read(&text)
        .map_err(|e| refuse("render-install", e))?
        .fort_version;
    let template = fsutil::read(&root.join(assemble::INSTALL_TEMPLATE))?;
    let base = format!("{}/v{version}", assemble::BASE_URL);
    match assemble::render_install(&template, &version, &key, &base) {
        Ok(script) => {
            std::fs::write(out, script).map_err(crate::report::XtaskError::io(out))?;
            Ok(Vec::new())
        }
        Err(left) => Ok(left),
    }
}
