//! `cargo xtask release probe-check <ref>`: the probe image the manifest pins (design/16 §2.4) is a
//! two-platform index built from this tag's `examples/probe/`. A **hard gate** (decision 2): on any
//! mismatch `preflight` fails, so nothing is assembled or published.
//!
//! - `docker buildx imagetools inspect --raw` gives an OCI index whose platforms are exactly
//!   `linux/amd64` and `linux/arm64` (attestation entries `unknown/unknown` are ignored);
//! - `--format '{{json .Image}}'` gives each platform's `org.opencontainers.image.revision` R,
//!   and the two agree;
//! - R is an ancestor of HEAD, and `examples/probe/` is unchanged between R and HEAD;
//! - every `FROM` in `examples/probe/Dockerfile` is pinned by digest.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::Value;

use super::exec::{Call, Runner, arg, refuse};
use super::manifest;
use crate::report::{Finding, Result};

/// The probe image's source, relative to the checkout.
pub const SOURCE: &str = "examples/probe";
const REVISION: &str = "org.opencontainers.image.revision";
const PLATFORMS: [&str; 2] = ["linux/amd64", "linux/arm64"];

fn json(runner: &dyn Runner, call: &Call) -> Result<Value> {
    let ran = runner.run(call)?;
    if !ran.ok {
        return Err(refuse(
            "probe-check",
            format!("`{}` failed: {}", call.line(), ran.stderr),
        ));
    }
    serde_json::from_slice(&ran.stdout)
        .map_err(|e| refuse("probe-check", format!("`{}`: {e}", call.line())))
}

fn platforms(index: &Value) -> BTreeSet<String> {
    let manifests = index.get("manifests").and_then(Value::as_array);
    manifests
        .into_iter()
        .flatten()
        .filter_map(|m| {
            let p = m.get("platform")?;
            Some(format!(
                "{}/{}",
                p.get("os")?.as_str()?,
                p.get("architecture")?.as_str()?
            ))
        })
        .filter(|p| p != "unknown/unknown")
        .collect()
}

fn at(message: String) -> Finding {
    Finding::new("RELEASE", message).at("fort.images.probe")
}

/// The one revision both platforms of the index were built from, or why there is none.
fn revision(runner: &dyn Runner, reference: &str) -> Result<std::result::Result<String, Finding>> {
    let inspect = |extra: &[&str]| {
        Call::new("docker", ["buildx", "imagetools", "inspect"])
            .args(extra.iter().copied())
            .args([reference])
    };
    let found = platforms(&json(runner, &inspect(&["--raw"]))?);
    if found
        != PLATFORMS
            .iter()
            .map(|p| (*p).to_owned())
            .collect::<BTreeSet<_>>()
    {
        let m =
            format!("the index's platforms are {found:?}, not exactly linux/amd64 and linux/arm64");
        return Ok(Err(at(m)));
    }
    let images = json(runner, &inspect(&["--format", "{{json .Image}}"]))?;
    let label = |p: &str| {
        let labels = images.get(p)?.get("config")?.get("Labels")?;
        labels.get(REVISION)?.as_str().map(str::to_owned)
    };
    match (label(PLATFORMS[0]), label(PLATFORMS[1])) {
        (Some(a), Some(b)) if a == b && !a.is_empty() => Ok(Ok(a)),
        _ => Ok(Err(at(format!(
            "the two platforms do not carry one {REVISION} label"
        )))),
    }
}

/// Every reason the probe image `reference` is not this tag's.
pub fn check(runner: &dyn Runner, root: &Path, reference: &str) -> Result<Vec<Finding>> {
    let revision = match revision(runner, reference)? {
        Ok(r) => r,
        Err(finding) => return Ok(vec![finding]),
    };
    let revision = revision.as_str();
    let root_arg = arg(root)?;
    let git =
        |args: &[&str]| Call::new("git", ["-C", root_arg.as_str()]).args(args.iter().copied());
    let mut out = Vec::new();
    if !runner
        .run(&git(&["merge-base", "--is-ancestor", revision, "HEAD"]))?
        .ok
    {
        out.push(at(format!(
            "built from {revision}, which is not an ancestor of HEAD"
        )));
    } else if !runner
        .run(&git(&["diff", "--quiet", revision, "HEAD", "--", SOURCE]))?
        .ok
    {
        out.push(at(format!(
            "{SOURCE}/ changed since {revision}, the commit the image was built from"
        )));
    }
    let dockerfile = crate::fsutil::read(&root.join(SOURCE).join("Dockerfile"))?;
    for unpinned in manifest::scan_images(&dockerfile) {
        let m = format!("`{unpinned}` is not pinned by digest");
        out.push(Finding::new("SEC-009", m).at(format!("{SOURCE}/Dockerfile")));
    }
    Ok(out)
}
