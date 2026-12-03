//! Image pull with the digest check (design/10 §3.3, TLH-004): a tool-server container is only
//! ever created from an image whose `RepoDigests` contain the pinned `repo@sha256:…`.

use crate::container::{Docker, DockerError, ImageInfo, RegistryCredentials};
use crate::host::ToolHostError;
use crate::spec::ImageDigestRef;

/// The repository of a reference: `<registry-host>[:port]/<path>` without a `:tag`.
fn repository(reference: &str) -> &str {
    let last = reference.rfind('/').unwrap_or(0);
    match reference.get(last..).and_then(|tail| tail.rfind(':')) {
        Some(colon) => reference.get(..last + colon).unwrap_or(reference),
        None => reference,
    }
}

/// `repo@sha256:<hex>`: the only form the image is pulled, inspected and checked by.
pub fn pinned_reference(image: &ImageDigestRef) -> String {
    format!(
        "{}@sha256:{}",
        repository(image.reference()),
        image.digest()
    )
}

/// `repo@digest` in Docker's fully qualified form: a first path component that is not a
/// registry host (no `.` or `:`, not `localhost`) means `docker.io`, and a one-part Docker Hub
/// path means `library/<name>`. Docker reports `RepoDigests` in the short form (`redis@…`).
fn qualified(repo_digest: &str) -> String {
    let (repo, digest) = repo_digest.split_once('@').unwrap_or((repo_digest, ""));
    let (first, rest) = repo.split_once('/').unwrap_or(("", repo));
    let is_host = first.contains(['.', ':']) || first == "localhost";
    let (host, path) = if is_host {
        (first, rest)
    } else {
        ("docker.io", repo)
    };
    let hub = matches!(host, "docker.io" | "index.docker.io");
    let library = if hub && !path.contains('/') {
        "library/"
    } else {
        ""
    };
    let host = if hub { "docker.io" } else { host };
    format!("{host}/{library}{path}@{digest}")
}

/// Whether `info` carries the pinned digest, comparing fully qualified names.
fn has_digest(info: &ImageInfo, pinned: &str) -> bool {
    let pinned = qualified(pinned);
    info.repo_digests.iter().any(|d| qualified(d) == pinned)
}

/// The tool-host error of a failed pull: refused credentials are [`ToolHostError::RegistryAuth`].
pub fn map_pull_error(e: DockerError) -> ToolHostError {
    match e {
        DockerError::Unauthorized => ToolHostError::RegistryAuth,
        other => other.toolhost(ToolHostError::PullFailed),
    }
}

/// Makes the pinned image present and verified, and returns it. A present image that already
/// carries the digest is not pulled again. After a pull, an image without the digest is removed
/// and the result is [`ToolHostError::DigestMismatch`]; nothing is created from it.
pub async fn ensure_image(
    docker: &dyn Docker,
    image: &ImageDigestRef,
    auth: Option<&RegistryCredentials>,
) -> Result<ImageInfo, ToolHostError> {
    let pinned = pinned_reference(image);
    let inspect_err = |e: DockerError| e.toolhost(ToolHostError::PullFailed);
    if let Some(info) = docker.inspect_image(&pinned).await.map_err(inspect_err)?
        && has_digest(&info, &pinned)
    {
        return Ok(info);
    }
    docker
        .pull_image(&pinned, auth)
        .await
        .map_err(map_pull_error)?;
    match docker.inspect_image(&pinned).await.map_err(inspect_err)? {
        Some(info) if has_digest(&info, &pinned) => Ok(info),
        found => {
            let target = found.map_or(pinned, |info| info.id);
            // Best effort: the result is a mismatch whether or not the removal succeeds.
            let _ = docker.remove_image(&target).await;
            Err(ToolHostError::DigestMismatch)
        }
    }
}
