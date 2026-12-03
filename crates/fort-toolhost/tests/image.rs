//! Image pull with the digest check (design/10 §3.3, TLH-004), over `FakeDocker`.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use fort_testkit::docker::{DockerOp, FakeDocker};
use fort_toolhost::container::DockerError;
use fort_toolhost::container::image::{ensure_image, pinned_reference};
use fort_toolhost::{ImageDigestRef, ToolHostError};
use support::{image, spec};

// contract: TLH-004
#[tokio::test]
async fn tlh_004_digest_mismatch() {
    let fake = FakeDocker::new();
    let s = spec();
    let pinned = pinned_reference(&s.image);
    assert_eq!(
        pinned,
        format!("ghcr.io/acme/ops@sha256:{}", "a".repeat(64))
    );
    let port: fort_toolhost::ImageDigestRef =
        format!("localhost:5000/ops:v1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap();
    assert!(pinned_reference(&port).starts_with("localhost:5000/ops@sha256:"));
    fake.wrong_digest(&pinned);
    let r = ensure_image(&fake, &s.image, None).await;
    assert!(matches!(r, Err(ToolHostError::DigestMismatch)));
    assert_eq!(fake.calls_of(DockerOp::PullImage).len(), 1);
    assert_eq!(fake.calls_of(DockerOp::RemoveImage).len(), 1);
    assert!(
        fake.image(&pinned).is_none(),
        "the mismatched image is removed"
    );
    assert!(fake.calls_of(DockerOp::CreateContainer).is_empty());
    assert!(fake.created().is_empty());
}

// contract: TLH-004
#[tokio::test]
async fn tlh_004_present_image_is_not_pulled() {
    let fake = FakeDocker::new();
    let s = spec();
    let pinned = pinned_reference(&s.image);
    fake.with_image(&pinned, image());
    assert_eq!(ensure_image(&fake, &s.image, None).await.unwrap(), image());
    assert!(fake.calls_of(DockerOp::PullImage).is_empty());

    // Present but without the digest: pulled again, and accepted only once it carries it.
    let stale = FakeDocker::new();
    let mut other = image();
    other.repo_digests = vec![format!("ghcr.io/acme/ops@sha256:{}", "c".repeat(64))];
    stale.with_image(&pinned, other);
    let got = ensure_image(&stale, &s.image, None).await.unwrap();
    assert!(got.repo_digests.contains(&pinned));
    assert_eq!(stale.calls_of(DockerOp::PullImage)[0].target, pinned);

    // Docker reports a Docker Hub image by its short name; the digest still matches.
    let hub: ImageDigestRef = format!("docker.io/library/redis@sha256:{}", "a".repeat(64))
        .parse()
        .unwrap();
    let mut short = image();
    short.repo_digests = vec![format!("redis@sha256:{}", "a".repeat(64))];
    let docker = FakeDocker::new();
    docker.with_image(&pinned_reference(&hub), short.clone());
    assert_eq!(ensure_image(&docker, &hub, None).await.unwrap(), short);
    short.repo_digests = vec![format!("other/redis@sha256:{}", "a".repeat(64))];
    let wrong = FakeDocker::new();
    wrong.with_image(&pinned_reference(&hub), short);
    wrong.wrong_digest(&pinned_reference(&hub));
    let r = ensure_image(&wrong, &hub, None).await;
    assert!(matches!(r, Err(ToolHostError::DigestMismatch)));
}

// contract: TLH-004
#[tokio::test]
async fn tlh_004_pull_errors_map() {
    let cases = [
        (DockerError::Unauthorized, "registry"),
        (DockerError::Failed, "pull"),
        (DockerError::NotFound, "pull"),
        (DockerError::Unavailable, "unavailable"),
        (DockerError::Unsupported, "unavailable"),
        (DockerError::Timeout, "timeout"),
    ];
    for (e, want) in cases {
        let fake = FakeDocker::new();
        fake.fail(DockerOp::PullImage, e);
        let got = ensure_image(&fake, &spec().image, None).await.unwrap_err();
        let ok = match want {
            "registry" => matches!(got, ToolHostError::RegistryAuth),
            "pull" => matches!(got, ToolHostError::PullFailed),
            "unavailable" => matches!(got, ToolHostError::DockerUnavailable),
            _ => matches!(got, ToolHostError::DockerTimeout),
        };
        assert!(ok, "{e:?} -> {got:?}");
        assert!(fake.created().is_empty());
    }
}
