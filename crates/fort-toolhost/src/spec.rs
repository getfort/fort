//! The desired state of one tool server (design/10 §2.2).

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::policy_ir::{CredentialRef, HealthCheck, ImageRef, McpOptions, ToolResources};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::{BackendHost, SecretName, SpecHash, ToolServerId, ToolServerName};
use fort_core::{BundleHash, ProjectId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A digest-pinned image reference, `repo@sha256:…` (TLH-004): core's [`ImageRef`], which
/// refuses a reference without a digest.
pub type ImageDigestRef = ImageRef;

/// Container limits (CPU in thousandths, memory in MiB, process count): core's
/// [`ToolResources`], so the spec carries the IR's values unchanged.
pub type Resources = ToolResources;

/// The MCP revisions the server speaks and its request body limit: core's [`McpOptions`].
pub type McpEndpointOptions = McpOptions;

/// Everything toolhost needs to run one tool server's container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolServerSpec {
    /// The tool server row.
    pub id: ToolServerId,
    /// Its project.
    pub project: ProjectId,
    /// Its name (same charset as a secret name).
    pub name: ToolServerName,
    /// The pinned image.
    pub image: ImageDigestRef,
    /// Registry credentials: a tool secret of kind `registry`.
    pub registry_auth: Option<SecretName>,
    /// Container port.
    pub port: u16,
    /// MCP path: starts with `/`, at most 256 bytes, no query.
    pub path: String,
    /// The entrypoint; empty = the image's (`ToolServerIr.command`). Omitted from the spec
    /// hash when empty, so specs without one hash as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// The arguments (`cmd`). Empty = the image's cmd only when `command` is empty too: a
    /// replaced entrypoint drops the image's cmd (Docker, as Kubernetes). Omitted from the spec
    /// hash when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// `uid:gid`, when not the image's user.
    pub run_as: Option<(u32, u32)>,
    /// Root allowed (TLH-011).
    pub allow_root: bool,
    /// Non-secret environment.
    pub env: BTreeMap<String, String>,
    /// Secrets injected as environment variables (TLH-003).
    pub credentials: Vec<CredentialRef>,
    /// The backends the container may reach (POL-007).
    pub backends: Vec<BackendHost>,
    /// Container limits.
    pub resources: Resources,
    /// Health check.
    pub health: HealthCheck,
    /// MCP options.
    pub mcp: McpEndpointOptions,
    /// How long the relay waits for response headers.
    pub response_headers_timeout: Duration,
    /// The `doctor --probe` run this tool server belongs to; set by the probe runner only
    /// (design/16 §3.2). Omitted from the spec and its hash when unset, so every other spec
    /// hashes and stores as before (FU decision on #194).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeRun>,
}

/// One `doctor --probe` run, as its tool server needs it: the labels name the run, and the
/// deploy's ledger entry names the probe bundle (there is no active bundle to read it from).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeRun {
    /// The run (`fort.io/probe` and `fort.io/apply-id`, R101).
    pub probe_id: ApplyId,
    /// The probe bundle it serves.
    pub bundle_hash: BundleHash,
}

/// Domain tag of [`ToolServerSpec::spec_hash`].
const SPEC_TAG: &[u8] = b"fort/toolserver/spec/v1";
/// Domain tag used if the JCS form were ever refused (it cannot be for this type).
const SPEC_DEBUG_TAG: &[u8] = b"fort/toolserver/spec-debug/v1";

impl ToolServerSpec {
    /// SHA-256 over the JCS form of the spec followed by every referenced secret's name and
    /// version, sorted by name; a change in either triggers a rolling replace.
    ///
    /// Each part is separated by a NUL byte (names never contain one); the pairs are sorted
    /// by name, then version, so the input order never matters. The JCS form of this type
    /// always exists (no floats, string map keys); were it ever refused, the spec's `Debug`
    /// form is hashed under its own tag, so a changed spec still changes the hash.
    pub fn spec_hash(&self, secret_versions: &[(SecretName, u32)]) -> SpecHash {
        let (tag, body) = match serde_jcs::to_vec(self) {
            Ok(jcs) => (SPEC_TAG, jcs),
            Err(_) => (SPEC_DEBUG_TAG, format!("{self:?}").into_bytes()),
        };
        let mut versions: Vec<&(SecretName, u32)> = secret_versions.iter().collect();
        versions.sort_by(|a, b| (a.0.as_str(), a.1).cmp(&(b.0.as_str(), b.1)));
        let mut h = Sha256::new();
        h.update(tag);
        h.update([0]);
        h.update(&body);
        for (name, version) in versions {
            h.update([0]);
            h.update(name.as_str().as_bytes());
            h.update([0]);
            h.update(version.to_be_bytes());
        }
        SpecHash::from_bytes(h.finalize().into())
    }
}
