//! `RuntimeIntent` → OpenShell `SandboxPolicy` and `CreateSandboxRequest` (design/06 §3.12.2–
//! §3.12.4). `RuntimeIntent` is design/01 §2.8's type in `fort-core` (R62, R69).
//!
//! Pure (no I/O). The policy fails closed by construction (POL-019): every endpoint `enforce`,
//! never `tls: skip`, exactly one Fort gate entry (POL-006), strict MCP options and exact tool
//! names (POL-005), OpenShell's baseline filesystem only (RTM-012), images by digest (SEC-009).
//! `arc_llm_<name>` provider rules are `providers.rs` (M10b).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use fort_core::policy_ir::{IpNet, RuntimeIntent};
use fort_core::provider::{ProviderName, ProviderRecord};
use fort_core::runtime::LandlockCompatibility;
use fort_core::toolhost::ForbiddenDestinations;
use fort_core::{AgentId, BundleHash, Generation};

use crate::pb::openshell::sandbox::v1::SandboxPolicy;
use crate::pb::openshell::v1::SandboxSpec;

mod filesystem;
mod labels;
mod limits;
mod middleware;
mod network;
mod providers;
mod relay;
mod spec;

#[cfg(test)]
mod props;
#[cfg(test)]
mod providers_hardening_tests;
#[cfg(test)]
mod providers_tests;
#[cfg(test)]
mod tests;

/// Adapter input besides the intent (architecture §C, design/06 §3.12.2).
#[derive(Clone, Debug)]
pub struct DeployContext {
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The bundle the intent was compiled from.
    pub bundle_hash: BundleHash,
    /// Host facts and fixed names.
    pub host: HostEnv,
    /// The project's registered providers, from `DeployInputs::providers` (R78).
    pub providers: BTreeMap<ProviderName, ProviderRecord>,
    /// Destinations no agent may reach, from `DeployInputs::forbidden` (PRV-010).
    pub forbidden: Arc<ForbiddenDestinations>,
}

/// Host facts the mapping needs (design/06 §3.12.2).
#[derive(Clone, Debug)]
pub struct HostEnv {
    /// The relay's host name as agents reach it.
    pub relay_host: String,
    /// The relay's port (7450).
    pub relay_port: u16,
    /// The docker0 address (`allowed_ips` of `arc_tools`).
    pub docker0_ip: Ipv4Addr,
    /// The tools subnet.
    pub tools_subnet: IpNet,
    /// The middleware registration name (`fort-mcp`).
    pub middleware_name: String,
    /// `[openshell] landlock_compatibility` (D17).
    pub landlock_compatibility: LandlockCompatibility,
    /// `[providers].allow_insecure_http`, read at every compile: a plain-HTTP openai-compatible
    /// provider deploys only while it is on (design/08 §2.6, SPA-346).
    pub allow_insecure_http: bool,
}

/// The compiled sandbox: the OpenShell request, kept private to this crate. The generated
/// OpenShell code cannot be named from outside:
///
/// ```compile_fail,E0603
/// // contract: ARC-001
/// use fort_openshell::pb::openshell::v1::open_shell_client::OpenShellClient;
/// ```
#[derive(Debug)]
pub struct CompiledSandbox {
    name: String,
    labels: BTreeMap<String, String>,
    spec: SandboxSpec,
}

#[allow(dead_code, reason = "read by the adapter's CreateSandbox call (M08e)")]
impl CompiledSandbox {
    /// The D19 sandbox name.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The labels the compile step knows; the adapter adds `fort.io/project`.
    pub(crate) fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    /// The sandbox spec, with the compiled policy.
    pub(crate) fn spec(&self) -> &SandboxSpec {
        &self.spec
    }
}

/// The intent cannot be mapped. The adapter reports `Limit` as `RuntimeError::Rejected` and
/// `NotImplemented` as `RuntimeError::NotImplemented`, never as a policy refusal.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// A limit of design/06 §3.12.4 is exceeded, or a fail-closed guard refused the intent
    /// (POL-019).
    #[error("{what} exceeds the gateway limit")]
    Limit {
        /// Which limit.
        what: &'static str,
    },
    /// The agent declares a provider its project has not registered.
    #[error("provider `{name}` is not registered in the project")]
    ProviderUnknown {
        /// The provider.
        name: String,
    },
    /// The provider is not Ready, or its stored parameters no longer derive its endpoints.
    #[error("provider `{name}` is not ready")]
    ProviderNotReady {
        /// The provider.
        name: String,
    },
    /// Two providers, or a provider and the agent's own env, use the same env name (PRV-006).
    #[error("env name `{env}` is used by both `{first}` and `{second}`")]
    ProviderEnvCollision {
        /// The env name.
        env: String,
        /// Who used it first: a provider, or the agent env.
        first: String,
        /// The provider that used it again.
        second: String,
    },
    /// The provider's base URL is plain `http`, and `providers.allow_insecure_http` is off.
    #[error(
        "provider `{name}` uses plain http, which providers.allow_insecure_http no longer allows"
    )]
    ProviderInsecureHttp {
        /// The provider.
        name: String,
    },
    /// The provider would set a reserved env name (design/01 §2.4.3).
    #[error("provider `{name}` sets `{env}`, which {why}")]
    ProviderEnvReserved {
        /// The provider.
        name: String,
        /// The env name.
        env: String,
        /// Why it is reserved.
        why: &'static str,
    },
    /// An endpoint of the provider may reach a forbidden destination (PRV-010).
    #[error("an endpoint of provider `{name}` may reach a forbidden destination")]
    ProviderEndpointForbidden {
        /// The provider.
        name: String,
    },
    /// Not implemented yet.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The step.
        what: &'static str,
    },
}

/// Maps `intent` to the sandbox OpenShell runs (design/06 §3.12.3, §3.12.4).
pub fn compile_runtime_policy(
    intent: &RuntimeIntent,
    ctx: &DeployContext,
) -> Result<CompiledSandbox, CompileError> {
    limits::guard(intent)?;
    let llm = providers::compile(intent, ctx)?;
    let mut network_policies: std::collections::HashMap<_, _> =
        network::egress(&intent.egress).into_iter().collect();
    network_policies.extend(llm.rules);
    if let Some(tools) = relay::tools(intent, &ctx.host) {
        network_policies.insert(relay::KEY.to_owned(), tools);
    }
    let (key, gate) = middleware::entry(ctx)?;
    let policy = SandboxPolicy {
        version: 1,
        filesystem: Some(filesystem::filesystem()),
        landlock: Some(filesystem::landlock(ctx.host.landlock_compatibility)),
        process: Some(filesystem::process()),
        network_policies,
        network_middlewares: std::collections::HashMap::from([(key, gate)]),
    };
    let labels = labels::labels(ctx.agent_id, ctx.generation);
    let environment = spec::environment(intent, llm.env);
    limits::check(intent, &policy, &labels, &environment)?;
    Ok(CompiledSandbox {
        name: labels::sandbox_name(ctx.agent_id, ctx.generation),
        labels,
        spec: spec::sandbox_spec(intent, policy, environment),
    })
}
