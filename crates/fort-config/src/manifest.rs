//! The release manifest compiled into every `fort` and `fortd` binary (design/11 §2.2): the
//! Fort/OpenShell pair, the gateway tarballs' SHA-256s and every image by digest (OPS-006,
//! SEC-009). It lives here so `fortd`, the API's probe precondition and the CLI all read it
//! (R78).
//!
//! The probe image, the `[profiles]` hashes and the signing key are optional in the format (the
//! shipped `EMBEDDED` pins all three): a missing value means "unavailable" to whoever reads it,
//! never a default.

use std::collections::BTreeMap;
use std::str::FromStr;

use fort_core::policy_ir::{ImageRef, Sha256Digest};
use serde::Deserialize;

/// The provider kinds `[profiles]` may name (design/08 `ProviderKind`).
const PROFILE_KINDS: [&str; 6] = [
    "anthropic",
    "openai",
    "openai-compatible",
    "bedrock",
    "vertex",
    "azure-openai",
];

/// The release manifest, parsed and checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// This release's version.
    pub fort_version: String,
    /// The highest `state.db` migration this build ships.
    pub schema_state: u32,
    /// The highest `ledger.db` migration this build ships.
    pub schema_ledger: u32,
    /// The pinned OpenShell release.
    pub openshell: OpenShellRelease,
    /// The `doctor --probe` image (`[fort.images] probe`, design/16 §2.4); `None` in a build that pins none.
    pub probe_image: Option<ImageRef>,
    /// Provider-profile template hashes by provider kind (M10a).
    pub profiles: BTreeMap<String, Sha256Digest>,
    /// The minisign key that verifies the next release; `None` in a build that pins none.
    pub minisign_pubkey: Option<String>,
}

/// The OpenShell pair Fort is qualified with (design/11 §3.15.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenShellRelease {
    /// Its version, e.g. `0.1.9`.
    pub version: String,
    /// Its commit.
    pub commit: String,
    /// The `x86_64` gateway tarball.
    pub gateway_x86_64: Artifact,
    /// The `aarch64` gateway tarball.
    pub gateway_aarch64: Artifact,
    /// The supervisor image.
    pub supervisor: ImageRef,
    /// The sandbox runtime image.
    pub sandbox_runtime: ImageRef,
    /// The gateway's default sandbox image (never used by Fort-created sandboxes).
    pub default_image: ImageRef,
}

/// A downloadable file and its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// An `https://` URL.
    pub url: String,
    /// Its SHA-256.
    pub sha256: Sha256Digest,
}

/// A host architecture with a gateway tarball.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// `x86_64`.
    X86_64,
    /// `aarch64`.
    Aarch64,
}

/// The manifest is not valid.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Not TOML of the manifest's shape (unknown keys included).
    #[error("release manifest: {0}")]
    Toml(String),
    /// A value is not valid; the key, never the value.
    #[error("release manifest: invalid {key}")]
    Invalid {
        /// The key.
        key: &'static str,
    },
}

impl Manifest {
    /// The manifest compiled into this binary.
    pub fn embedded() -> Result<Self, ManifestError> {
        Self::parse(EMBEDDED)
    }

    /// Parses and checks a manifest.
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        let raw: RawManifest =
            toml::from_str(text).map_err(|e| ManifestError::Toml(e.message().to_owned()))?;
        let os = raw.openshell;
        let probe_image = match raw.fort.and_then(|f| f.images).and_then(|i| i.probe) {
            Some(p) => Some(image(&p, "fort.images.probe")?),
            None => None,
        };
        let mut profiles = BTreeMap::new();
        for (kind, hash) in raw.profiles {
            if !PROFILE_KINDS.contains(&kind.as_str()) {
                return Err(ManifestError::Invalid { key: "profiles" });
            }
            let hex = hash.strip_prefix("sha256:");
            let digest = hex.and_then(|h| Sha256Digest::from_str(h).ok());
            profiles.insert(
                kind,
                digest.ok_or(ManifestError::Invalid { key: "profiles" })?,
            );
        }
        let minisign_pubkey = raw.signing.map(|s| s.minisign_pubkey);
        if minisign_pubkey.as_ref().is_some_and(String::is_empty) {
            return Err(ManifestError::Invalid {
                key: "signing.minisign_pubkey",
            });
        }
        Ok(Self {
            fort_version: nonempty(raw.fort_version, "fort_version")?,
            schema_state: raw.schema_state,
            schema_ledger: raw.schema_ledger,
            openshell: OpenShellRelease {
                version: nonempty(os.version, "openshell.version")?,
                commit: nonempty(os.commit, "openshell.commit")?,
                gateway_x86_64: artifact(os.gateway.x86_64, "openshell.gateway.x86_64")?,
                gateway_aarch64: artifact(os.gateway.aarch64, "openshell.gateway.aarch64")?,
                supervisor: image(&os.images.supervisor, "openshell.images.supervisor")?,
                sandbox_runtime: image(
                    &os.images.sandbox_runtime,
                    "openshell.images.sandbox_runtime",
                )?,
                default_image: image(&os.images.default_image, "openshell.images.default_image")?,
            },
            probe_image,
            profiles,
            minisign_pubkey,
        })
    }

    /// The gateway tarball for `arch`.
    pub fn gateway(&self, arch: Arch) -> &Artifact {
        match arch {
            Arch::X86_64 => &self.openshell.gateway_x86_64,
            Arch::Aarch64 => &self.openshell.gateway_aarch64,
        }
    }
}

fn nonempty(s: String, key: &'static str) -> Result<String, ManifestError> {
    if s.is_empty() {
        Err(ManifestError::Invalid { key })
    } else {
        Ok(s)
    }
}

/// `repo@sha256:<64 lowercase hex>` only (OPS-006, SEC-009).
fn image(s: &str, key: &'static str) -> Result<ImageRef, ManifestError> {
    ImageRef::from_str(s).map_err(|_| ManifestError::Invalid { key })
}

fn artifact(raw: RawArtifact, key: &'static str) -> Result<Artifact, ManifestError> {
    let sha256 = Sha256Digest::from_str(&raw.sha256).map_err(|_| ManifestError::Invalid { key })?;
    if !raw.url.starts_with("https://") || raw.url.len() <= "https://".len() {
        return Err(ManifestError::Invalid { key });
    }
    Ok(Artifact {
        url: raw.url,
        sha256,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    fort_version: String,
    schema_state: u32,
    schema_ledger: u32,
    openshell: RawOpenShell,
    fort: Option<RawFort>,
    #[serde(default)]
    profiles: BTreeMap<String, String>,
    signing: Option<RawSigning>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOpenShell {
    version: String,
    commit: String,
    gateway: RawGateways,
    images: RawImages,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGateways {
    x86_64: RawArtifact,
    aarch64: RawArtifact,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifact {
    url: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImages {
    supervisor: String,
    sandbox_runtime: String,
    default_image: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFort {
    images: Option<RawFortImages>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFortImages {
    probe: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSigning {
    minisign_pubkey: String,
}

/// The manifest built into this binary (design/11 §2.2). Kept here as TOML text, not a file
/// read with `include_str!` (ARC-008 allows only listed data files); M20a publishes this text
/// as the signed release asset.
pub const EMBEDDED: &str = r#"# release-manifest.toml (design/11 §2.2): `fort_config::manifest::EMBEDDED`, compiled into every
# `fort` and `fortd` binary and read by `Manifest::embedded()`; `fort up` installs only what it names (OPS-006).
fort_version  = "0.0.0"    # equals the workspace version (checked by a test)
schema_state  = 13         # highest state.db migration this build ships (checked by a test)
schema_ledger = 1          # highest ledger.db migration this build ships (checked by a test)

[openshell]
version = "0.1.9"
commit  = "ce58cf8"

[openshell.gateway.x86_64]
url    = "https://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-x86_64-unknown-linux-gnu.tar.gz"
sha256 = "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3"   # upstream checksums file; re-checked on the VM (M26a, L-A1)

[openshell.gateway.aarch64]
url    = "https://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-aarch64-unknown-linux-gnu.tar.gz"
sha256 = "a41701c2dc7ac1aba13b0d48678dcb95090055aa42a2103b2ae712fb79338b1a"   # upstream checksums file; re-checked on the VM (M26a, L-A1)

[openshell.images]
# multi-arch OCI index digests of tag 0.1.9 (still published under NVIDIA's GHCR namespace;
# v0.1.10 moves to Quay), read 2026-11-26 and re-checked on the VMs (M26a, L-A1)
supervisor      = "ghcr.io/nvidia/openshell/supervisor@sha256:f1ec231b5dbe5b6a40c33acb2ac847995aabb959a56134ef6d7d7aa4f43199d3"
sandbox_runtime = "ghcr.io/nvidia/openshell/sandbox@sha256:e57d07cd6cc1fc314b80368d6b51ec6fbf825fb62cd8f081312941180846866f"
default_image   = "nvcr.io/nvidia/base/ubuntu@sha256:7e0f726d635d440d28a7f18e6498d3bdb76c7038bd4c90a090c21eb7c9f40686"   # never used by Fort-created sandboxes; pinned anyway

[fort.images]
# the multi-arch OCI index digest the `probe-0.0.0` tag run printed (run 45378160389, RELEASING.md)
probe           = "ghcr.io/getfort/fort-probe@sha256:dd9739549857c96cc486f25fe052a0192c4005d32b33972e2756c6efba7f1c5f"   # `doctor --probe` agent + tool server image (design/16 §2.4)

# Provider-profile templates (M10a): `fort_openshell::profiles::template_sha256` of each,
# checked by `prv_manifest_hashes_match`.
[profiles]
anthropic         = "sha256:68b71fc9cbc6d5ffb05e5056651f6ac952d22e3f104cfc843549126cee4505cd"
openai            = "sha256:4cf1945b10f88574b4c6eda6056fbf1755fece9b7d89ccb5867253efec81c73c"
openai-compatible = "sha256:13da06fb44b364105b53ebaca63daf161a27dfc80dce1c8ad52c3b362dff52b6"
azure-openai      = "sha256:9dc81e1707a8e3a2a365829160cbe2dce284b9c239775c0e9279295a55befe5b"
bedrock           = "sha256:b0cf2162a8592ad02a2c2f75a019fd8393d7fa065774ac0158150381b6cbf0ee"
vertex            = "sha256:3d53e303523071b24b75b1f3cb7afe1355d1493a11dd4d2d181a6d30008aeecd"

# The owner's release key (RELEASING.md); `fort upgrade` and `cargo xtask release verify` trust only it.
[signing]
minisign_pubkey = "RWTiMP386swjjC20bckE/hsY/5SrZiTAfoBA0LbTd7O7ZHL+kL08yhFz"   # key id 8C23CCEAFCFD30E2
"#;

#[cfg(test)]
#[path = "manifest_tests.rs"]
mod tests;
