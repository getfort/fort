//! The server's compile environment (design/01 §3.1, §3.4): the engine, the shipped provider
//! templates, the registered providers, the stored tool secrets, the forbidden destinations and
//! the DNS check. `ValidateBundle`, `DiffBundle` and `ApplyBundle` compile against it.

use std::collections::{BTreeMap, BTreeSet};

use fort_config::DaemonConfig;
use fort_config::openshell::Landlock;
use fort_core::policy_ir::{EnvName, PolicyIr, ProjectName, ProviderName};
use fort_core::provider::ProviderStatus;
use fort_core::runtime::LandlockCompatibility;
use fort_core::toolhost::{HostOrNet, SecretName};
use fort_store::types::ProviderQuery;
use fort_warden_policy::{BundleSource, CompileEnv, ServerCompileEnv, canonical_bundle};

use super::state::Services;
use crate::error::ApiError;

/// The projects a candidate tar declares (`projects/<name>/…`). A tar that does not read, or a
/// directory that is not a project name, adds nothing: the compile reports it.
pub(crate) fn candidate_projects(tar: &[u8]) -> BTreeSet<ProjectName> {
    let Ok(canonical) = canonical_bundle(&BundleSource::Tar(tar.to_vec())) else {
        return BTreeSet::new();
    };
    canonical
        .files
        .iter()
        .filter_map(|f| {
            let path = f.path.to_string();
            let mut parts = path.split('/');
            match (parts.next(), parts.next()) {
                (Some("projects"), Some(p)) => ProjectName::new(p).ok(),
                _ => None,
            }
        })
        .collect()
}

/// The registered providers' endpoints and env names, per project.
type Registered = (
    BTreeMap<ProjectName, BTreeMap<ProviderName, Vec<HostOrNet>>>,
    BTreeMap<ProjectName, BTreeMap<ProviderName, BTreeSet<EnvName>>>,
);

/// Every provider that counts as registered: only `ready` and `degraded`; one being created,
/// deleted or orphaned gets the compiler's not-registered diagnostic (M10c). The env names are
/// its credential and plain variables (design/08 §3.7).
async fn registered(services: &Services) -> Result<Registered, ApiError> {
    let deps = &services.deps;
    let query = ProviderQuery {
        org: deps.org.clone(),
        project: None,
        status: None,
    };
    let (mut endpoints, mut env): Registered = Default::default();
    for p in deps.providers.list(query).await? {
        if !matches!(
            p.status,
            ProviderStatus::Ready {} | ProviderStatus::Degraded { .. }
        ) {
            continue;
        }
        // A provider of a project that is no longer live can reach no agent of the bundle.
        let Some(project) = deps
            .projects
            .resolve(&deps.org, &p.project_id.to_string())
            .await?
        else {
            continue;
        };
        let names = p
            .env
            .credential
            .iter()
            .chain(&p.env.plain)
            .cloned()
            .collect();
        env.entry(project.name.clone())
            .or_default()
            .insert(p.name.clone(), names);
        endpoints
            .entry(project.name)
            .or_default()
            .insert(p.name.clone(), deps.profiles.endpoints(&p));
    }
    Ok((endpoints, env))
}

/// The compile environment for a candidate whose projects are `candidate`, with `active` the
/// active bundle's IR. Any store error fails the call (fail closed).
pub(crate) async fn server_env(
    services: &Services,
    active: Option<&PolicyIr>,
    candidate: &BTreeSet<ProjectName>,
) -> Result<CompileEnv, ApiError> {
    let deps = &services.deps;
    let (registered_providers, registered_provider_env) = registered(services).await?;
    let names: BTreeSet<&ProjectName> = active
        .into_iter()
        .flat_map(|ir| ir.projects.keys())
        .chain(candidate)
        .collect();
    let mut tool_secrets = BTreeMap::new();
    for name in names {
        // A project with no live row (new in the candidate) has no secrets yet.
        let Some(project) = deps.projects.resolve(&deps.org, name.as_str()).await? else {
            continue;
        };
        let meta = deps.tool_secrets.list_meta(&project.id).await?;
        let set: BTreeSet<SecretName> = meta.into_iter().map(|m| m.name).collect();
        tool_secrets.insert(name.clone(), set);
    }
    Ok(CompileEnv {
        engine: deps.engine.clone(),
        provider_hosts: deps.profiles.shipped_hosts(),
        provider_env_names: deps.profiles.shipped_env_names(),
        server: Some(ServerCompileEnv {
            registered_providers,
            registered_provider_env,
            tool_secrets,
            forbidden: deps.forbidden.for_compile(),
            dns: Some(deps.dns.clone()),
        }),
        allow_reserved_projects: false,
    })
}

/// The daemon's `openshell.landlock_compatibility` as the core setting the intent hashes use.
pub(crate) fn landlock(config: &DaemonConfig) -> LandlockCompatibility {
    match config.openshell.landlock_compatibility {
        Landlock::HardRequirement => LandlockCompatibility::HardRequirement,
        Landlock::BestEffort => LandlockCompatibility::BestEffort,
    }
}
