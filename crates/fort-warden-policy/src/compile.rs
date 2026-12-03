//! The compile pipeline (design/01 §3.1).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use fort_core::policy_ir::{EnvName, HostPattern, PolicyIr, ProjectName, ProviderName};
use fort_core::provider::ProviderKind;
use fort_core::toolhost::{ForbiddenDestinations, HostOrNet, SecretName};

use crate::checks::{backends, env as env_checks, hosts, providers};
use crate::diag::{self, DiagCode, DiagOrigin, Diagnostic, Severity};
use crate::engine::PolicyEngine;
use crate::ir::{IrParts, build_ir};
use crate::resolve::{kinds, refs};
use crate::schema::{self, SchemaBundle};
use crate::source::hash::canonical_bundle;
use crate::source::layout::BundleSource;

/// Everything a compile depends on besides the bundle.
#[derive(Clone)]
pub struct CompileEnv {
    /// The Cedar engine for step 8, injected by the caller (API, CLI): this crate never depends
    /// on `fort-warden-cedar` (R78).
    pub engine: Arc<dyn PolicyEngine>,
    /// Every shipped provider profile's hosts (`ProviderProfiles::shipped_hosts`).
    pub provider_hosts: Vec<(ProviderKind, HostPattern)>,
    /// Credential env names of the shipped profiles.
    pub provider_env_names: BTreeSet<EnvName>,
    /// Server-only inputs; `None` for local validate.
    pub server: Option<ServerCompileEnv>,
    /// True only when `ProbeRunner` compiles the generated `fort-probe` bundle: skips E0209.
    pub allow_reserved_projects: bool,
}

/// The inputs only the daemon has.
#[derive(Clone)]
pub struct ServerCompileEnv {
    /// Registered providers and their endpoints, per project (`ProviderProfiles::endpoints`).
    pub registered_providers: BTreeMap<ProjectName, BTreeMap<ProviderName, Vec<HostOrNet>>>,
    /// Every env name each registered provider gives its agents, per project (E0608, PRV-006):
    /// credential, plain, and the names the adapter sets for its kind (design/08 §3.7). A
    /// declared, registered provider without an entry is refused (E0608), so M10c fills this.
    pub registered_provider_env: BTreeMap<ProjectName, BTreeMap<ProviderName, BTreeSet<EnvName>>>,
    /// Stored tool secrets, per project.
    pub tool_secrets: BTreeMap<ProjectName, BTreeSet<SecretName>>,
    /// The forbidden destinations, filled by toolhost (design/10 §3.10).
    pub forbidden: ForbiddenDestinations,
    /// The apply-time hostname check (§3.4).
    pub dns: Option<Arc<dyn DnsCheck>>,
}

/// Resolves a hostname at apply time (W0603); implemented in `fort-api`.
pub trait DnsCheck: Send + Sync {
    /// The addresses `host` resolves to.
    fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, DnsError>;
}

/// A DNS lookup failed; the apply proceeds without W0603 (design/01 §4).
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The lookup timed out (`policy.dns_timeout`).
    #[error("dns timeout")]
    Timeout,
    /// The resolver failed.
    #[error("dns lookup failed")]
    Failed,
}

/// A compiled bundle.
#[derive(Clone, Debug)]
pub struct Compiled {
    /// The canonical bundle tar.
    pub tar: Vec<u8>,
    /// The IR.
    pub ir: PolicyIr,
    /// Warnings (errors reject the bundle).
    pub warnings: Vec<Diagnostic>,
}

/// Compiles a bundle: YAML → core `PolicyIr`, checked by `env.engine` (design/01 §3.1 steps
/// 1–9). Errors are collected, and a step runs only when its inputs exist; any error rejects
/// the bundle.
pub fn compile(source: &BundleSource, env: &CompileEnv) -> Result<Compiled, Vec<Diagnostic>> {
    let canonical = canonical_bundle(source).map_err(diag::finish)?;
    let shaped = schema::load(&canonical.files).map_err(diag::finish)?;
    let bundle = &shaped.bundle;
    let mut diags = shaped.warnings;
    diags.extend(reserved_projects(bundle, env));
    let (projects, found) = refs::resolve(bundle, env);
    diags.extend(found);
    if !has_errors(&diags) {
        diags.extend(projects.values().flat_map(kinds::check));
    }
    diags.extend(backends::check(bundle, env));
    diags.extend(hosts::check(bundle, env));
    diags.extend(env_checks::check(bundle, env));
    diags.extend(providers::check(bundle, env));
    if has_errors(&diags) {
        return Err(diag::finish(diags));
    }
    let parts = IrParts {
        source_schema_version: bundle.root.doc.schema_version,
        bundle_hash: canonical.hash,
        projects,
    };
    let checked =
        build_ir(parts)
            .map_err(|e| e.to_string())
            .and_then(|ir| match env.engine.load(&ir) {
                Ok(_) => Ok(ir),
                Err(e) => Err(format!("the engine refused the IR: {e}")),
            });
    match checked {
        Ok(ir) => Ok(Compiled {
            tar: canonical.tar,
            ir,
            warnings: diag::finish(diags),
        }),
        Err(message) => {
            let internal = format!("compiler bug: {message}");
            diags.push(Diagnostic::bundle_error(
                DiagCode::E0901,
                internal,
                DiagOrigin::Local,
            ));
            Err(diag::finish(diags))
        }
    }
}

fn has_errors(diags: &[Diagnostic]) -> bool {
    diags.iter().any(|d| d.severity == Severity::Error)
}

/// OpenShell's built-in workspace (vendored `datamodel.proto`: "Use `default` to select the
/// gateway's default workspace"). A project's workspace takes the project's name, and Fort never
/// adopts a workspace it did not make, so a project of this name could never become ready.
const OPENSHELL_DEFAULT_WORKSPACE: &str = "default";

/// E0209: `fort-` project names are Fort's own, unless `allow_reserved_projects` (R74).
/// E0210: `default` is OpenShell's; nothing lifts it (SPA-726).
fn reserved_projects(b: &SchemaBundle, env: &CompileEnv) -> Vec<Diagnostic> {
    b.projects
        .values()
        .filter_map(|p| {
            let name = &p.project.doc.name;
            let raw = name.value.as_str();
            let (code, message) = if raw == OPENSHELL_DEFAULT_WORKSPACE {
                let why = "it is OpenShell's built-in workspace; choose another name";
                (
                    DiagCode::E0210,
                    format!("project name `{raw}` is reserved: {why}"),
                )
            } else if raw.starts_with("fort-") && !env.allow_reserved_projects {
                let why = "`fort-` names are Fort's own";
                (
                    DiagCode::E0209,
                    format!("project name `{raw}` is reserved: {why}"),
                )
            } else {
                return None;
            };
            Some(name.span.error(code, &p.project.file, message))
        })
        .collect()
}

/// Runs every check `compile` runs and returns all diagnostics (errors and warnings).
pub fn validate(source: &BundleSource, env: &CompileEnv) -> Vec<Diagnostic> {
    match compile(source, env) {
        Ok(c) => c.warnings,
        Err(d) => d,
    }
}
