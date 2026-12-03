//! Model-provider domain types, the `ProviderProfiles` and `ProfileCatalogSource` seams and the
//! secret wrapper (design/08 §2.1, §2.5).
//!
//! The API (registration, `CompileEnv`) and the ledger (OCSF `summary.provider`) name these types
//! without depending on the adapter, which renders profiles behind [`ProviderProfiles`] (R78).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::error::InvalidValue;
use crate::ids::{AgentId, ProjectId, SandboxId, ulid_id, validated_string};
use crate::policy_ir::{EnvName, HostPattern, IpNet};
use crate::runtime::OpId;
use crate::toolhost::HostOrNet;

pub use crate::policy_ir::ProviderName;

ulid_id!(
    /// A registered provider (design/15 `providers.id`).
    ProviderId
);

/// Which upstream API a provider is. Text form kebab-case (`openai-compatible`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    /// Anthropic's API.
    Anthropic,
    /// The `OpenAI` API.
    Openai,
    /// Any `OpenAI`-compatible endpoint (vLLM, gateways, …).
    OpenaiCompatible,
    /// AWS Bedrock.
    Bedrock,
    /// Google Vertex AI.
    Vertex,
    /// Azure `OpenAI`.
    AzureOpenai,
}

/// How the gateway authenticates to the provider. Text form kebab-case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialMode {
    /// A static API key (anthropic, openai, azure-openai, openai-compatible).
    ApiKey,
    /// No credential (openai-compatible only, e.g. an in-VPC server without auth).
    None,
    /// Bedrock: the gateway's ambient AWS credentials call `sts:AssumeRole`.
    AwsAssumeRole,
    /// Bedrock: long-lived source keys stored as gateway refresh material.
    AwsAssumeRoleSourceKeys,
    /// Bedrock: a static access key (discouraged).
    AwsStaticKeys,
    /// Vertex: a service-account key, minted into access tokens by the gateway.
    GcpServiceAccount,
}

validated_string!(
    /// A provider base URL or endpoint: `http(s)://host[:port][/path]`, no user info, query or
    /// fragment, at most 2048 printable ASCII bytes. Which hosts and schemes are accepted is the
    /// registration's rule (design/08 §3.1).
    EndpointUrl,
    "must be http(s)://host[:port][/path] without user info, query or fragment",
    is_endpoint_url
);
validated_string!(
    /// An HTTP header name: 1–64 lowercase token characters.
    HeaderName,
    "must be 1-64 lowercase HTTP token characters",
    |s| (1..=64).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"!#$%&'*+-.^_`|~".contains(&c))
);
validated_string!(
    /// An AWS region: `^[a-z]{2}(-gov)?-[a-z]+-[0-9]$`.
    AwsRegion,
    "must match ^[a-z]{2}(-gov)?-[a-z]+-[0-9]$",
    is_aws_region
);

/// Azure endpoint host suffixes accepted at registration.
pub const AZURE_SUFFIXES: &[&str] = &[
    "openai.azure.com",
    "cognitiveservices.azure.com",
    "services.ai.azure.com",
];

/// Non-secret registration parameters (`providers.spec_json`; ledger `provider_registered`).
/// Absent options are omitted; `null` is refused (design/04 §2.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ProviderParams {
    /// Anthropic: where OpenShell places the key (owner decision `3B` on #442).
    Anthropic {
        /// `x-api-key` (the default, what Claude Code sends) or `Authorization: Bearer` (what the
        /// Python `anthropic` library sends, M0 L-I12): OpenShell v0.1.8 on substitutes a key
        /// only where its profile says. The default is omitted when serialized, so a provider
        /// registered before this field keeps its stored bytes and its rendered profile.
        #[serde(default, skip_serializing_if = "AnthropicAuth::is_default")]
        auth: AnthropicAuth,
    },
    /// `OpenAI`: nothing to configure.
    Openai {},
    /// An `OpenAI`-compatible endpoint.
    OpenaiCompatible {
        /// Where it serves.
        base_url: EndpointUrl,
        /// How the key is sent.
        auth: CompatAuth,
        /// The key's variable (default `OPENAI_API_KEY`).
        key_env: EnvName,
        /// The base URL's variable (default `OPENAI_BASE_URL`).
        base_url_env: EnvName,
        /// Required when the host resolves to a private address; never loopback or link-local.
        allowed_ips: Vec<IpNet>,
    },
    /// Azure `OpenAI`.
    AzureOpenai {
        /// `https://<resource>.<suffix>`, suffix in [`AZURE_SUFFIXES`].
        endpoint: EndpointUrl,
        /// Exported as `OPENAI_API_VERSION` when set.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ledger_payload::present"
        )]
        api_version: Option<String>,
    },
    /// AWS Bedrock.
    Bedrock {
        /// 1–8 regions.
        regions: Vec<AwsRegion>,
        /// Use the FIPS endpoints.
        fips: bool,
        /// The role to assume (the `AwsAssumeRole*` modes).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ledger_payload::present"
        )]
        role_arn: Option<String>,
        /// The role's external id.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ledger_payload::present"
        )]
        external_id: Option<String>,
        /// The STS session name (default `fort-<provider name>`).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ledger_payload::present"
        )]
        session_name: Option<String>,
    },
    /// Google Vertex AI.
    Vertex {
        /// The Google Cloud project.
        project_id: String,
        /// 1–8 locations, e.g. `us-east5`, `global`.
        regions: Vec<String>,
        /// The service account's e-mail, from the key file.
        client_email: String,
    },
}

/// Where an Anthropic provider's key is placed in each request (owner decision `3B` on #442).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnthropicAuth {
    /// The `x-api-key` header.
    #[default]
    XApiKey,
    /// `Authorization: Bearer <key>`.
    Bearer,
}

impl AnthropicAuth {
    /// The default, `x-api-key`.
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::XApiKey
    }
}

/// How an `OpenAI`-compatible endpoint takes its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompatAuth {
    /// `Authorization: Bearer <key>`. (Empty braces reject unknown members.)
    Bearer {},
    /// The key in the named header.
    Header {
        /// The header.
        name: HeaderName,
    },
    /// No key.
    None {},
}

/// A provider's environment variable names (never values).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderEnv {
    /// Variables that receive credential placeholders.
    pub credential: Vec<EnvName>,
    /// Non-secret variables (base URL, API version, region).
    pub plain: Vec<EnvName>,
}

/// A provider's registration state (`providers.status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderStatus {
    /// Being created in OpenShell. (Empty braces reject unknown members.)
    Registering {},
    /// Usable.
    Ready {},
    /// The gateway's credential refresh needs attention.
    Degraded {
        /// OpenShell's recovery action (`reauthorize`, `fix_configuration`, `investigate`).
        recovery: String,
    },
    /// Registered here but missing in OpenShell.
    Orphaned {},
    /// Being deleted.
    Deleting {},
}

/// The non-secret record of one provider, as the compiler and the API use it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRecord {
    /// Its id.
    pub id: ProviderId,
    /// The project it belongs to.
    pub project_id: ProjectId,
    /// Its name, unique per project.
    pub name: ProviderName,
    /// Which upstream API.
    pub kind: ProviderKind,
    /// How the gateway authenticates.
    pub mode: CredentialMode,
    /// Non-secret parameters.
    pub params: ProviderParams,
    /// The template version it was rendered from.
    pub template_version: u32,
    /// The OpenShell profile id (install-wide unique).
    pub profile_id: String,
    /// SHA-256 of the rendered profile.
    pub profile_sha256: [u8; 32],
    /// Variable names.
    pub env: ProviderEnv,
    /// Registration state.
    pub status: ProviderStatus,
}

/// A rendered OpenShell provider profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedProfile {
    /// The profile id.
    pub id: String,
    /// The profile YAML.
    pub yaml: String,
    /// SHA-256 of `yaml`.
    pub sha256: [u8; 32],
}

/// The catalog the `fort` interceptor vends to the gateway (design/08 §2.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogSnapshot {
    /// Hex SHA-256 of the JCS of the sorted profile list.
    pub revision: String,
    /// Every profile, sorted by id.
    pub profiles: Vec<RenderedProfile>,
}

/// Rendering a profile failed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// No shipped template for the kind and mode.
    #[error("no profile template")]
    TemplateMissing,
    /// The parameters do not fit the template.
    #[error("invalid provider parameters: {0}")]
    InvalidParams(String),
}

/// Rendering and endpoint derivation from the shipped templates (design/08 §2.6, §3.6).
/// Implemented by `fort-openshell::profiles::Templates` (pure) and injected by fortd.
pub trait ProviderProfiles: Send + Sync {
    /// The OpenShell profile for `p`.
    fn render(&self, p: &ProviderRecord) -> Result<RenderedProfile, ProfileError>;
    /// Every host, IP literal and `allowed_ips` entry `p`'s endpoints use (PRV-010).
    fn endpoints(&self, p: &ProviderRecord) -> Vec<HostOrNet>;
    /// The hosts of every shipped template (`CompileEnv.provider_hosts`).
    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)>;
    /// The variable names of every shipped template (`CompileEnv.provider_env_names`).
    fn shipped_env_names(&self) -> BTreeSet<EnvName>;
}

/// The provider-profile catalog, implemented in `fort-api` over the store and
/// [`ProviderProfiles`], and injected into the interceptor (design/08 §2.5).
pub trait ProfileCatalogSource: Send + Sync {
    /// The current catalog.
    fn snapshot(&self) -> CatalogSnapshot;
}

/// Which of an agent's declared providers owns a destination host (design/04 §3.6, design/08 §3.9).
///
/// The ledger ingest calls it once per OCSF record that has a `dst_host`, on the request path,
/// so an implementation answers from an in-memory snapshot and never does I/O or blocks. The
/// answer only enriches evidence (`summary.provider`); it affects no enforcement decision.
pub trait ProviderHostLookup: Send + Sync {
    /// The name of the provider declared by `agent` whose host set contains `dst_host`, or
    /// `None` when none does or the agent declares none.
    fn provider_for(&self, agent: AgentId, dst_host: &str) -> Option<ProviderName>;
}

/// A secret string: zeroized on drop, `Debug` is `[redacted]`, no `Display`, `Clone` or
/// `Serialize` (SEC-002, RTM-005).
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps `s`.
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    /// The secret, for the one place that must send it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Secret material collected at registration (design/08 §2.1); moved into the adapter.
#[derive(Debug, Default)]
pub struct ProviderSecret {
    /// An API key.
    pub api_key: Option<SecretString>,
    /// An AWS access key id.
    pub aws_access_key_id: Option<SecretString>,
    /// An AWS secret access key.
    pub aws_secret_access_key: Option<SecretString>,
    /// An AWS session token.
    pub aws_session_token: Option<SecretString>,
    /// A Google service account's private key, extracted from the key file by the CLI.
    pub gcp_private_key: Option<SecretString>,
}

/// What `Runtime::register_provider` creates in OpenShell (design/08 §2.4, R48).
#[derive(Debug)]
pub struct ProviderRegistration {
    /// The provider's name.
    pub name: ProviderName,
    /// The rendered profile it uses.
    pub profile_id: String,
    /// Fort labels.
    pub labels: BTreeMap<String, String>,
    /// Static credentials, by variable (may be empty).
    pub credentials: BTreeMap<EnvName, SecretString>,
    /// Always `None` in v0: the adapter refuses `Some`, and a refresh is configured as its own op
    /// with `rotate_provider(RefreshReconfigure)` (design/08 §3.1, M08b E4 (b)).
    pub refresh: Option<RefreshConfig>,
    /// OpenShell's at-most-once admission id, kept across retries.
    pub request_id: OpId,
}

/// Gateway-managed credential refresh.
#[derive(Debug)]
pub struct RefreshConfig {
    /// The credential the gateway mints, e.g. `AWS_ACCESS_KEY_ID`.
    pub credential_key: EnvName,
    /// How it mints it.
    pub strategy: RefreshStrategy,
    /// Non-secret material.
    pub material: BTreeMap<String, String>,
    /// Secret material, e.g. a private key.
    pub secret_material: BTreeMap<String, SecretString>,
}

/// How the gateway refreshes a credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RefreshStrategy {
    /// `sts:AssumeRole`.
    AwsStsAssumeRole,
    /// A Google service-account JWT exchange.
    GoogleServiceAccountJwt,
}

/// What `Runtime::rotate_provider` does (design/08 §3.3).
#[derive(Debug)]
pub enum ProviderRotation {
    /// New static credentials.
    Static {
        /// The provider.
        name: ProviderName,
        /// The new values.
        credentials: BTreeMap<EnvName, SecretString>,
        /// Admission id.
        request_id: OpId,
    },
    /// Force a re-mint under the same refresh configuration.
    RefreshRotate {
        /// The provider.
        name: ProviderName,
        /// The credential to re-mint.
        credential_key: EnvName,
        /// Admission id.
        request_id: OpId,
    },
    /// A new refresh configuration (new authorisation epoch).
    RefreshReconfigure {
        /// The provider.
        name: ProviderName,
        /// The new configuration.
        refresh: RefreshConfig,
        /// Admission id.
        request_id: OpId,
    },
}

/// A provider created in OpenShell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRef {
    /// Its name.
    pub name: ProviderName,
    /// The profile it uses.
    pub profile_id: String,
}

/// Per-sandbox outcome of a rotation (ledger `provider_rotated.sandboxes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxCredentialState {
    /// The sandbox uses the new credential.
    Ready,
    /// Installing it failed.
    Failed,
    /// The supervisor withheld it.
    Withheld,
    /// Still pending when the wait ended.
    Pending,
}

/// What a rotation did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// Outcome per attached sandbox.
    pub sandboxes: Vec<(SandboxId, SandboxCredentialState)>,
}

/// The recovery action a degraded refresh needs (OpenShell's structured code).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshRecovery {
    /// Transient; the gateway retries by itself.
    Retry,
    /// Re-authorise (new role, key or consent).
    Reauthorize,
    /// Fix the refresh configuration.
    FixConfiguration,
    /// Look at the gateway logs.
    Investigate,
}

/// A provider's refresh state in the runtime (design/08 §4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProviderRuntimeStatus {
    /// `None` while healthy or without refresh.
    pub recovery: Option<RefreshRecovery>,
    /// OpenShell's structured failure code, never `LAST_ERROR` text.
    pub failure_code: Option<String>,
}

fn is_endpoint_url(s: &str) -> bool {
    let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    s.len() <= 2048
        && s.bytes().all(|c| c.is_ascii_graphic())
        && !s.contains(['?', '#'])
        && !authority.contains('@')
        && authority_host(authority)
            .is_some_and(|h| HostPattern::from_str(h).is_ok() && !h.contains('*'))
}

/// The host of `host[:port]` or `[v6][:port]`, if the port is valid.
fn authority_host(authority: &str) -> Option<&str> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, after) = v6.split_once(']')?;
            // Brackets hold an IPv6 literal only, and only `:<port>` may follow them.
            host.parse::<std::net::Ipv6Addr>().ok()?;
            match after {
                "" => (host, None),
                _ => (host, Some(after.strip_prefix(':')?)),
            }
        }
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port_ok = port.is_none_or(|p| {
        p.bytes().all(|c| c.is_ascii_digit()) && !p.starts_with('0') && p.parse::<u16>().is_ok()
    });
    port_ok.then_some(host)
}

fn is_aws_region(s: &str) -> bool {
    let mut parts: Vec<&str> = s.split('-').collect();
    let gov = parts.get(1) == Some(&"gov");
    if gov {
        parts.remove(1);
    }
    let lower = |p: &str| !p.is_empty() && p.bytes().all(|c| c.is_ascii_lowercase());
    matches!(parts.as_slice(), [cc, area, n]
        if cc.len() == 2 && lower(cc) && lower(area) && n.len() == 1 && n.bytes().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;
