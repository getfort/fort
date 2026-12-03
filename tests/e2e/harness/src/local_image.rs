//! The names a run gives the images a suite builds itself (`tests/e2e/<suite>/images/<name>`).
//! They are pinned into the release manifest and into bundles, both of which require an
//! `ImageRef` whose first segment is a registry host. So a local image is
//! `localhost/fort-e2e/<name>`: Docker builds and resolves a `localhost/…` name with no registry,
//! and `ImageRef` accepts `localhost` as a host.

/// The repository every local image lives under.
pub const REPO: &str = "localhost/fort-e2e";

/// `localhost/fort-e2e/<name>:local`, the tag a build gives it.
pub fn tag(name: &str) -> String {
    format!("{REPO}/{name}:local")
}

/// `localhost/fort-e2e/<name>@<digest>`, the form the manifest and bundles pin. `digest` is
/// `sha256:<hex>`.
pub fn pinned(name: &str, digest: &str) -> String {
    format!("{REPO}/{name}@{digest}")
}

#[cfg(test)]
#[path = "local_image_tests.rs"]
mod tests;
