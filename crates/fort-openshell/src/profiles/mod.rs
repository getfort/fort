//! Provider-profile templates rendered into OpenShell provider profiles (design/08 §2.6). Pure;
//! compiled with the `profiles` feature. [`Templates`] is the core `ProviderProfiles` (R78):
//! every profile it renders has passed [`lint`]; operator-supplied hosts are checked first
//! (PRV-005); [`ProviderProfiles::endpoints`] only extracts, so an invalid record still names
//! every destination for PRV-010.

use std::collections::BTreeSet;

use fort_core::policy_ir::{EnvName, HostPattern};
use fort_core::provider::{
    ProfileError, ProviderKind, ProviderProfiles, ProviderRecord, RenderedProfile,
};
use fort_core::toolhost::HostOrNet;

pub(crate) mod hosts;
mod lint;
mod render;
pub mod sentinel;
mod templates;
#[cfg(feature = "runtime")]
pub(crate) mod to_proto;

pub use lint::{DENY_HOSTS, LintError, lint};
pub use templates::template_sha256;
#[cfg(feature = "runtime")]
pub use to_proto::ConvertError;

/// The hosts of every shipped template, as patterns (design/01 POL-013 refuses raw egress to
/// them). openai-compatible has none: its endpoints are checked per registered provider.
const SHIPPED_HOSTS: [(ProviderKind, &str); 11] = [
    (ProviderKind::Anthropic, "api.anthropic.com"),
    (ProviderKind::Openai, "api.openai.com"),
    (ProviderKind::AzureOpenai, "*.openai.azure.com"),
    (ProviderKind::AzureOpenai, "*.cognitiveservices.azure.com"),
    (ProviderKind::AzureOpenai, "*.services.ai.azure.com"),
    (ProviderKind::Bedrock, "bedrock-runtime.*.amazonaws.com"),
    (
        ProviderKind::Bedrock,
        "bedrock-runtime-fips.*.amazonaws.com",
    ),
    (ProviderKind::Vertex, "*-aiplatform.googleapis.com"),
    (ProviderKind::Vertex, "aiplatform.googleapis.com"),
    (ProviderKind::Vertex, "aiplatform.us.rep.googleapis.com"),
    (ProviderKind::Vertex, "aiplatform.eu.rep.googleapis.com"),
];

/// The variable names every shipped template injects or exports (design/08 §3.2, §3.7).
const SHIPPED_ENV: [&str; 9] = [
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_API_VERSION",
    "AZURE_OPENAI_API_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
];

/// The shipped templates, injected into fortd and `fort-api` as `ProviderProfiles` (R78).
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Templates {
    /// `[providers].allow_insecure_http`: plain-HTTP openai-compatible endpoints on private
    /// `allowed_ips` only (design/08 §2.6).
    allow_insecure_http: bool,
}

impl Templates {
    /// The templates compiled into this binary; plain HTTP refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// As [`Templates::new`], with `[providers].allow_insecure_http`.
    pub fn new_with(allow_insecure_http: bool) -> Self {
        Self {
            allow_insecure_http,
        }
    }
}

impl ProviderProfiles for Templates {
    fn render(&self, p: &ProviderRecord) -> Result<RenderedProfile, ProfileError> {
        render::render(p, self.allow_insecure_http)
    }

    fn endpoints(&self, p: &ProviderRecord) -> Vec<HostOrNet> {
        hosts::destinations(&p.params)
    }

    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)> {
        // A pattern the type refuses would be a gap in POL-013; the test pins the full list.
        SHIPPED_HOSTS
            .iter()
            .filter_map(|(k, h)| HostPattern::new(*h).ok().map(|h| (*k, h)))
            .collect()
    }

    fn shipped_env_names(&self) -> BTreeSet<EnvName> {
        SHIPPED_ENV
            .iter()
            .filter_map(|n| EnvName::new(*n).ok())
            .collect()
    }
}

#[cfg(test)]
mod hosts_tests;
#[cfg(test)]
mod lint_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[cfg(feature = "runtime")]
mod to_proto_tests;
