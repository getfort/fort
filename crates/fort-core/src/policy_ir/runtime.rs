//! `RuntimeIntent` and its parts (design/01 §2.8, the only definition, R62): what the runtime
//! adapter turns into a sandbox. Data only; `fort-warden-policy` builds it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use super::ir::AgentKey;
use super::names::{
    BinaryPattern, EgressName, EnvName, HostPattern, IpNet, McpMethod, McpVersion, PathGlob,
    ProviderName, ServerName, Sha256Digest, ToolName,
};
use crate::error::InvalidValue;

/// Everything about one agent's sandbox that comes from policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeIntent {
    /// The agent.
    pub agent: AgentKey,
    /// Digest-pinned image (POL-003).
    pub image: ImageRef,
    /// `command ++ args`, non-empty; no shell parsing.
    pub argv: Vec<String>,
    /// User env ∪ injected `FORT_*` variables.
    pub env: BTreeMap<EnvName, String>,
    /// Container limits.
    pub resources: AgentResources,
    /// Crash restart policy (R11).
    pub restart: RestartPolicy,
    /// Executables allowed network access; sorted, deduplicated, non-empty.
    pub binaries: Vec<BinaryPattern>,
    /// Exactly the declared providers (POL-004).
    pub providers: BTreeSet<ProviderName>,
    /// Sorted by name.
    pub egress: Vec<EgressIntent>,
    /// Sorted by server; one per `tool_access` entry.
    pub tool_endpoints: Vec<ToolEndpointIntent>,
}

/// A digest-pinned OCI image: `<registry-host>[:port]/<path>[:tag]@sha256:<hex>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "ImageRefFields", into = "ImageRefFields")]
pub struct ImageRef {
    reference: String,
    digest: Sha256Digest,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageRefFields {
    reference: String,
    digest: Sha256Digest,
}

impl ImageRef {
    /// Validates `reference` (`<registry-host>[:port]/<path>[:tag]`, without the digest; the
    /// registry host is required: its first component contains `.` or `:` or is `localhost`).
    pub fn new(reference: impl Into<String>, digest: Sha256Digest) -> Result<Self, InvalidValue> {
        let reference = reference.into();
        let host = reference.split('/').next().unwrap_or_default();
        let qualified = host.contains(['.', ':']) || host == "localhost";
        let well_formed = (3..=2048).contains(&reference.len())
            && reference.bytes().all(|c| c.is_ascii_graphic() && c != b'@')
            && reference.split('/').count() >= 2
            && reference.split('/').all(|seg| !seg.is_empty());
        if qualified && well_formed {
            Ok(Self { reference, digest })
        } else {
            Err(InvalidValue::new(
                "ImageRef",
                "must be <registry-host>[:port]/<path>[:tag]@sha256:<64 lowercase hex>",
            ))
        }
    }

    /// The reference without the digest.
    pub fn reference(&self) -> &str {
        &self.reference
    }

    /// The image digest.
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@sha256:{}", self.reference, self.digest)
    }
}

impl FromStr for ImageRef {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (reference, digest) = s.split_once("@sha256:").ok_or(InvalidValue::new(
            "ImageRef",
            "must end in @sha256:<64 lowercase hex>",
        ))?;
        Self::new(reference, digest.parse()?)
    }
}

impl TryFrom<ImageRefFields> for ImageRef {
    type Error = InvalidValue;

    fn try_from(f: ImageRefFields) -> Result<Self, Self::Error> {
        Self::new(f.reference, f.digest)
    }
}

impl From<ImageRef> for ImageRefFields {
    fn from(i: ImageRef) -> Self {
        Self {
            reference: i.reference,
            digest: i.digest,
        }
    }
}

/// Agent container limits (the Docker driver honours limits only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentResources {
    /// Thousandths of a CPU.
    pub cpus_milli: u32,
    /// Memory in MiB.
    pub memory_mb: u32,
}

/// OpenShell's crash restart policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    /// Never restart.
    Never,
    /// Restart after a crash (default).
    OnFailure,
    /// Always restart.
    Always,
}

/// One declared egress destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressIntent {
    /// Unique within the agent.
    pub name: EgressName,
    /// Destination host.
    pub host: HostPattern,
    /// Destination ports.
    pub ports: BTreeSet<u16>,
    /// Private ranges reachable through a wildcard host.
    pub allowed_ips: Vec<IpNet>,
    /// REST (L7 rules) or opaque TCP.
    pub kind: EgressKind,
    /// Effective binaries (agent-wide unless narrowed).
    pub binaries: Vec<BinaryPattern>,
}

/// How egress traffic is inspected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressKind {
    /// HTTP with method/path rules.
    Rest(RestAccess),
    /// Opaque TCP (owner decision O9).
    Tcp,
}

/// REST access: a preset or explicit rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestAccess {
    /// An OpenShell access preset.
    Preset(AccessPreset),
    /// Explicit method/path rules.
    Rules(Vec<RestRule>),
}

/// OpenShell's REST access presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessPreset {
    /// `read-only`.
    ReadOnly,
    /// `read-write`.
    ReadWrite,
    /// `full`.
    Full,
}

/// One REST egress rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestRule {
    /// The method.
    pub method: HttpMethodOrAny,
    /// The path glob.
    pub path: PathGlob,
}

/// An HTTP method of an egress rule, or `*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethodOrAny {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `OPTIONS`.
    Options,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// Any method (`*`).
    #[serde(rename = "*")]
    Any,
}

/// The relay endpoint of one tool server for this agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEndpointIntent {
    /// The server.
    pub server: ServerName,
    /// `/tools/<server>/mcp`.
    pub relay_path: String,
    /// Explicit (POL-005).
    pub mcp_versions: BTreeSet<McpVersion>,
    /// Explicit (POL-005).
    pub max_body_bytes: u32,
    /// Methods allowed for this agent, excluding `tools/call`.
    pub allowed_methods: BTreeSet<McpMethod>,
    /// Declared tools some allow/ask rule of this agent can match.
    pub prefilter_tools: BTreeSet<ToolName>,
    /// Declared tools hit by a predicate-free deny rule.
    pub denied_tools: BTreeSet<ToolName>,
}
