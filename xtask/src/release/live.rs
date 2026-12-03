//! `cargo xtask release verify --live --arch <a>`: the real artefacts against the checkout's
//! manifest (OPS-006), on every `v*` tag. `fort up --dry-run` only plans, so this is the check that
//! the pinned files exist and match:
//!
//! - every gateway tarball (both architectures, from either runner) is downloaded over `https`
//!   and hashed;
//! - every pinned image (supervisor, sandbox runtime, default, probe) has an index listing
//!   `linux/amd64` and `linux/arm64`, pulls by digest natively, and shows that digest in
//!   `RepoDigests`.
//!
//! The private probe needs a `docker login ghcr.io` first; the workflow does it through
//! `--password-stdin`, so no token reaches xtask. [`dry_run_check`] reads `fort up --dry-run`'s
//! output for manifest resolution only.

use std::fs;
use std::path::Path;

use serde_json::Value;

use super::exec::{self, Call, Runner, arg};
use super::manifest::{self, Image};
use super::sums::sha256_hex;
use crate::report::{Finding, Result, XtaskError};

/// Downloads a URL to a file.
pub trait Fetch {
    /// Fetches `url` into `dest`; an error when it cannot.
    fn fetch(&self, url: &str, dest: &Path) -> Result<()>;
}

/// `curl -fsSL --proto =https --max-filesize 512M`.
pub struct Curl<'a>(pub &'a dyn Runner);

impl Fetch for Curl<'_> {
    fn fetch(&self, url: &str, dest: &Path) -> Result<()> {
        let call = Call::new(
            "curl",
            ["-fsSL", "--proto", "=https", "--max-filesize", "512M", "-o"],
        )
        .args([arg(dest)?, url.to_owned()]);
        exec::checked(self.0, &call).map(|_| ())
    }
}

/// Checks every pinned artefact of the manifest `text`; `tmp` holds the downloads.
pub fn check(
    text: &str,
    fetch: &dyn Fetch,
    docker: &dyn Runner,
    tmp: &Path,
) -> Result<Vec<Finding>> {
    let pinned = match manifest::read(text) {
        Ok(p) => p,
        Err(e) => return Ok(vec![Finding::new("OPS-006", e).at(manifest::MANIFEST_RS)]),
    };
    fs::create_dir_all(tmp).map_err(XtaskError::io(tmp))?;
    let mut out = Vec::new();
    for gateway in &pinned.gateways {
        let at = |m: String| Finding::new("OPS-006", m).at(gateway.key.clone());
        if !gateway.url.starts_with("https://") {
            out.push(at("is not an https URL; nothing was fetched".to_owned()));
            continue;
        }
        let dest = tmp.join(format!("{}.tar.gz", gateway.arch.name()));
        if let Err(e) = fetch.fetch(&gateway.url, &dest) {
            out.push(at(format!("download failed: {e}")));
            continue;
        }
        let bytes = fs::read(&dest).map_err(XtaskError::io(&dest))?;
        if sha256_hex(&bytes) != gateway.sha256 {
            out.push(at(
                "the downloaded tarball's SHA-256 differs from the manifest".to_owned(),
            ));
        }
    }
    for image in &pinned.images {
        out.extend(image_findings(docker, image)?);
    }
    Ok(out)
}

fn platforms(index: &[u8]) -> Vec<String> {
    let value: Value = serde_json::from_slice(index).unwrap_or(Value::Null);
    let manifests = value.get("manifests").and_then(Value::as_array);
    manifests
        .into_iter()
        .flatten()
        .filter_map(|m| m.get("platform"))
        .filter_map(|p| {
            let os = p.get("os").and_then(Value::as_str)?;
            let arch = p.get("architecture").and_then(Value::as_str)?;
            Some(format!("{os}/{arch}"))
        })
        .collect()
}

fn image_findings(docker: &dyn Runner, image: &Image) -> Result<Vec<Finding>> {
    let reference = image.reference();
    let at = |m: String| vec![Finding::new("SEC-009", m).at(image.key)];
    let inspect = Call::new(
        "docker",
        [
            "buildx",
            "imagetools",
            "inspect",
            "--raw",
            reference.as_str(),
        ],
    );
    let ran = docker.run(&inspect)?;
    if !ran.ok {
        return Ok(at(format!("index inspect failed: {}", ran.stderr)));
    }
    let listed = platforms(&ran.stdout);
    for platform in ["linux/amd64", "linux/arm64"] {
        if !listed.iter().any(|p| p == platform) {
            return Ok(at(format!("the index has no {platform} image")));
        }
    }
    let pull = docker.run(&Call::new("docker", ["pull", reference.as_str()]))?;
    if !pull.ok {
        return Ok(at(format!("docker pull by digest failed: {}", pull.stderr)));
    }
    let digests = Call::new(
        "docker",
        [
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            reference.as_str(),
        ],
    );
    let ran = docker.run(&digests)?;
    let names: Vec<String> = serde_json::from_slice(&ran.stdout).unwrap_or_default();
    if !ran.ok || !names.contains(&reference) {
        return Ok(at(format!("RepoDigests does not contain {reference}")));
    }
    Ok(Vec::new())
}

/// `fort up --dry-run`'s output resolves every manifest entry: S05 names the release folder, S06
/// the gateway binary, S07 each OpenShell image by digest. No download or hash is claimed.
pub fn dry_run_check(text: &str, output: &str) -> Vec<Finding> {
    let pinned = match manifest::read(text) {
        Ok(p) => p,
        Err(e) => return vec![Finding::new("RELEASE", e)],
    };
    let step =
        |id: &str, needle: &str| output.lines().any(|l| l.contains(id) && l.contains(needle));
    let mut wanted = vec![
        (
            "S05",
            "fort release".to_owned(),
            format!("/opt/fort/releases/{}", pinned.fort_version),
        ),
        (
            "S06",
            "openshell gateway".to_owned(),
            format!(
                "/opt/openshell/releases/{}/bin/openshell-gateway",
                pinned.openshell_version
            ),
        ),
    ];
    for image in pinned
        .images
        .iter()
        .filter(|i| i.key.starts_with("openshell."))
    {
        wanted.push((
            "S07",
            image.key.to_owned(),
            format!("image {}", image.reference()),
        ));
    }
    wanted
        .into_iter()
        .filter(|(id, _, needle)| !step(id, needle))
        .map(|(id, what, needle)| {
            Finding::new(
                "RELEASE",
                format!("{id} does not resolve {what} (`{needle}`)"),
            )
        })
        .collect()
}
