//! `RegisterProvider` (design/08 §3.1; M10c C1, C5–C8). The handler reads and checks the stream
//! (`provider_collect`, `provider_checks`), takes the provider's lock and the request record,
//! then runs the write (`provider_job`) on a task of its own that outlives a cancelled call (C8):
//!
//! 1. insert the row `registering` with op 1, and serve its profile;
//! 2. journal op 1 and `CreateProvider` (static credentials only);
//! 3. refresh modes: journal op 2 and `ConfigureProviderRefresh` (`RefreshReconfigure`);
//! 4. one transaction: `ready`, op's end, `provider_registered` and the stored response.
//!
//! A failure after the create deletes the gateway's provider (its own op) and the row, and
//! records `provider_registration_failed{stage}`; a failed delete leaves the row `orphaned` for
//! the upkeep. A failure before it removes the row. Either way the record is abandoned, so a
//! retry is a fresh call (M08h2 never stores an error), and the client gets the original error.

use std::sync::Arc;

use fort_core::identity::AuthzTarget;
use fort_core::provider::{
    ProfileError, ProviderId, ProviderName, ProviderRecord, ProviderStatus, RenderedProfile,
};
use fort_core::runtime::OpId;
use fort_core::{ActorRef, ProjectId};
use fort_proto::v1::{RegisterHeader, RegisterProviderRequest, RegisterProviderResponse};
use fort_store::types::Project;
use tonic::{Request, Streaming};

use super::agent_keyed::{self as keyed, Keyed, STORE_DEADLINE};
use super::apply::actor_of;
use super::provider::ProviderApi;
use super::provider_checks::{
    addresses_allowed, endpoints_allowed, env_names_allowed, env_of, identity_rules, lint_gate,
    mode_allowed, params_of, secrets_match,
};
use super::provider_collect::{Secrets, collect};
use super::provider_job::Job;
use super::state::Services;
use crate::authz::{ResolvedScope, call_context};
use crate::convert::provider::provider_from_json;
use crate::error::ApiError;

/// `RegisterProvider`'s record method.
pub(super) const REGISTER: &str = "fort.v1.ProviderService/RegisterProvider";

/// The shipped templates' version (`fort-openshell::profiles`, which `fort-api` may not name):
/// a build whose templates differ fails every render, closed.
const TEMPLATE_VERSION: u32 = 1;

/// The project `doctor --probe` owns: no provider is registered in it.
const PROBE_PROJECT: &str = "fort-probe";

/// The project the layer authorised and the caller as an actor.
pub(super) fn target<T>(r: &Request<T>) -> Result<(ProjectId, ActorRef), ApiError> {
    let ctx = call_context(r)?;
    let caller = ctx.caller.as_deref().ok_or(ApiError::Internal)?;
    match ctx.scope {
        ResolvedScope::Target(AuthzTarget::Project(p)) => Ok((p, actor_of(caller))),
        _ => Err(ApiError::Internal),
    }
}

fn fresh_id() -> ProviderId {
    ProviderId::from_ulid(ulid::Ulid::generate())
}

fn profile_error(e: &ProfileError) -> ApiError {
    match e {
        ProfileError::InvalidParams(_) => ApiError::invalid(
            "header.params",
            "the parameters do not fit the provider's template",
        ),
        ProfileError::TemplateMissing => ApiError::Internal,
    }
}

/// The answer a request record holds.
fn replay(v: &serde_json::Value) -> Result<RegisterProviderResponse, ApiError> {
    Ok(RegisterProviderResponse {
        provider: Some(provider_from_json(v)?),
    })
}

/// Every check before a write (§3.1): the record to register, its profile and its project.
async fn checked(
    api: &ProviderApi,
    s: &Services,
    project_id: ProjectId,
    header: &RegisterHeader,
    secrets: &Secrets,
) -> Result<(ProviderRecord, RenderedProfile, Project), ApiError> {
    let name = ProviderName::new(header.name.as_str())
        .map_err(|_| ApiError::invalid("header.name", "not a valid provider name"))?;
    let (kind, mode, params) = params_of(header)?;
    lint_gate(&api.inner.lint.borrow(), mode)?;
    mode_allowed(kind, mode, &s.config.providers)?;
    secrets_match(mode, secrets)?;
    identity_rules(mode, &params)?;
    env_names_allowed(&params)?;
    let project = s
        .deps
        .projects
        .resolve(&s.deps.org, &project_id.to_string())
        .await?;
    let project = project.ok_or(ApiError::NotFound)?;
    if project.name.as_str() == PROBE_PROJECT {
        return Err(ApiError::Refused {
            field: "header.project",
            reason: "project_reserved",
            message: "no provider is registered in project fort-probe",
        });
    }
    let mut record = ProviderRecord {
        id: fresh_id(),
        project_id,
        profile_id: format!("arc-{}-{}", project.name.as_str(), name.as_str()),
        name,
        kind,
        mode,
        env: env_of(mode, &params)?,
        params,
        template_version: TEMPLATE_VERSION,
        profile_sha256: [0; 32],
        status: ProviderStatus::Registering {},
    };
    // PRV-010 first: the shipped renderer refuses loopback and private literals with a generic
    // error, and the client is owed the forbidden-destination reason (the destinations come
    // from the parameters alone).
    endpoints_allowed(
        &s.deps.profiles.endpoints(&record),
        &s.deps.forbidden.current().set,
    )?;
    let rendered = s
        .deps
        .profiles
        .render(&record)
        .map_err(|e| profile_error(&e))?;
    // C6: whatever the project/name split, no provider takes the sentinel's id.
    if rendered.id == api.inner.catalog.sentinel_id() {
        return Err(ApiError::Refused {
            field: "header.name",
            reason: "provider_name_reserved",
            message: "the provider's profile id is reserved",
        });
    }
    record.profile_id.clone_from(&rendered.id);
    record.profile_sha256 = rendered.sha256;
    addresses_allowed(&s.deps.dns, &record.params).await?;
    Ok((record, rendered, project))
}

/// A record step's answer: the stored response, nothing (go on), or the refusal.
fn stored(
    r: Result<Option<serde_json::Value>, Keyed>,
) -> Result<Option<RegisterProviderResponse>, ApiError> {
    match r {
        Ok(Some(v)) => replay(&v).map(Some),
        Ok(None) => Ok(None),
        Err(Keyed::Down) => Err(ApiError::StoreBusy),
        Err(Keyed::Api(e)) => Err(e),
    }
}

/// `RegisterProvider`: see the module doc.
pub(super) async fn register(
    api: &ProviderApi,
    s: &Arc<Services>,
    r: Request<Streaming<RegisterProviderRequest>>,
) -> Result<RegisterProviderResponse, ApiError> {
    let (project_id, by) = target(&r)?;
    let cfg = &s.config.providers;
    let max = usize::try_from(cfg.max_secret_bytes).unwrap_or(usize::MAX);
    let (header, secrets) = collect(r.into_inner(), max).await?;
    // The layer checked the scope on this same first frame; the handler binds to its answer.
    if s.scopes.project(&header.project).await? != Some(project_id) {
        return Err(ApiError::Forbidden(Vec::new()));
    }
    let rid: OpId = header
        .request_id
        .parse()
        .map_err(|_| ApiError::invalid("header.request_id", "must be a UUID"))?;
    // The header only, `request_id` cleared: secrets are never hashed (C1).
    let key = keyed::key(rid, REGISTER, &header, |h| h.request_id.clear());
    let requests = &api.inner.requests;
    // A registration that already completed replays its saved answer before the live checks
    // (DNS, lint state, forbidden set), which only a fresh write needs.
    if let Some(done) = stored(keyed::lookup(requests, &key, s.clock.now(), STORE_DEADLINE).await)?
    {
        return Ok(done);
    }
    let (record, rendered, project) = checked(api, s, project_id, &header, &secrets).await?;
    let guard = api.inner.locks.try_lock(project_id, &record.name)?;
    let now = s.clock.now();
    if let Some(done) = stored(keyed::lookup(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    if s.deps
        .providers
        .get_by_name(&project_id, &record.name)
        .await?
        .is_some()
    {
        return Err(ApiError::AlreadyExists {
            reason: "provider_exists",
        });
    }
    // Admitted before anything durable: once shutdown's drain started, nothing is reserved
    // or written (gate 3 round 3).
    let admitted = s.drain.admit()?;
    if let Some(done) = stored(keyed::reserve(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    let job = Job {
        api: api.clone(),
        s: s.clone(),
        key,
        by,
        record,
        rendered,
        project,
        guard,
    };
    admitted.run(job.run(secrets)).await
}
