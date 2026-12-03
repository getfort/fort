//! Human authorization: loading the policy set and deciding one Cedar request (design/05
//! §2.13). Any Cedar error is an error verdict, never an allow (fail closed).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityUid, PolicySet, Request, Schema,
    ValidationMode, Validator,
};
use fort_core::EngineId;
use fort_warden_policy::authz_ir::{AuthzPrincipal, AuthzResource};
use fort_warden_policy::{
    AuthzIr, AuthzRequest, AuthzVerdict, EngineFailure, LoadedAuthz, PolicyError,
};

use super::policy_gen::{generate, policy_set, static_entities};
use super::schema_gen::{
    action_uid, break_glass_uid, group_uid, project_uid, schema_text, service_account_uid,
    system_uid, user_uid,
};

/// The engine-private state of one loaded set.
struct LoadedHuman {
    schema: Schema,
    policies: PolicySet,
    entities: Entities,
}

/// `PolicyEngine::load_authz` for Cedar: the set is strictly validated against the static
/// schema; any error or warning refuses it, so the caller keeps its previous set (RBAC-012).
pub(crate) fn load(engine: EngineId, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
    let (schema, warnings) = Schema::from_cedarschema_str(&schema_text()).map_err(invalid)?;
    let warnings: Vec<String> = warnings.map(|w| w.to_string()).collect();
    if !warnings.is_empty() {
        return Err(PolicyError::Validation(warnings.join("; ")));
    }
    let policies = policy_set(&generate(ir)?)?;
    let result = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
    let problems: Vec<String> = result
        .validation_errors()
        .map(ToString::to_string)
        .chain(result.validation_warnings().map(ToString::to_string))
        .collect();
    if !problems.is_empty() {
        return Err(PolicyError::Validation(problems.join("; ")));
    }
    let entities = Entities::from_entities(static_entities(ir)?, Some(&schema)).map_err(invalid)?;
    let loaded = LoadedHuman {
        schema,
        policies,
        entities,
    };
    Ok(LoadedAuthz::new(engine, ir.revision, Arc::new(loaded)))
}

/// `PolicyEngine::authorize` for Cedar.
pub(crate) fn authorize(engine: EngineId, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
    let Some(loaded) = p.inner().downcast_ref::<LoadedHuman>() else {
        return AuthzVerdict::error(engine, EngineFailure::Internal);
    };
    match decide(loaded, r) {
        Ok((allowed, determining)) => AuthzVerdict {
            allowed,
            determining,
            engine,
            error: None,
        },
        Err(failure) => AuthzVerdict::error(engine, failure),
    }
}

fn decide(l: &LoadedHuman, r: &AuthzRequest) -> Result<(bool, Vec<String>), EngineFailure> {
    let (principal, extra) =
        principal_entities(&r.principal).map_err(|_| EngineFailure::Internal)?;
    // The per-request principal and its groups are merged into a clone of the static
    // entities (M0: L-L1).
    let entities = l
        .entities
        .clone()
        .add_entities(extra, Some(&l.schema))
        .map_err(|_| EngineFailure::Internal)?;
    let action = action_uid(r.permission).map_err(|_| EngineFailure::Internal)?;
    let resource = match &r.resource {
        AuthzResource::System => system_uid(),
        AuthzResource::Project(id) => project_uid(id),
    }
    .map_err(|_| EngineFailure::Internal)?;
    // With the schema, a permission asked on a resource kind it does not apply to is refused
    // here (a Request error), never evaluated.
    let request = Request::new(
        principal,
        action,
        resource,
        Context::empty(),
        Some(&l.schema),
    )
    .map_err(|_| EngineFailure::Request)?;
    let resp = Authorizer::new().is_authorized(&request, &l.policies, &entities);
    if resp.diagnostics().errors().next().is_some() {
        return Err(EngineFailure::Eval);
    }
    let mut determining: Vec<String> = resp
        .diagnostics()
        .reason()
        .map(ToString::to_string)
        .collect();
    determining.sort();
    Ok((resp.decision() == Decision::Allow, determining))
}

/// The principal's uid and the entities a request adds: the principal, and for a user its
/// groups (deduplicated) as parents.
fn principal_entities(p: &AuthzPrincipal) -> Result<(EntityUid, Vec<Entity>), PolicyError> {
    match p {
        AuthzPrincipal::User { id, groups } => {
            let groups = groups
                .iter()
                .map(group_uid)
                .collect::<Result<BTreeSet<_>, _>>()?;
            let user = user_uid(id)?;
            let mut out: Vec<Entity> = groups
                .iter()
                .map(|g| Entity::new_no_attrs(g.clone(), HashSet::new()))
                .collect();
            out.push(Entity::new_no_attrs(
                user.clone(),
                groups.into_iter().collect(),
            ));
            Ok((user, out))
        }
        AuthzPrincipal::ServiceAccount { id } => {
            let sa = service_account_uid(id)?;
            Ok((sa.clone(), vec![Entity::new_no_attrs(sa, HashSet::new())]))
        }
        AuthzPrincipal::BreakGlass => {
            let bg = break_glass_uid()?;
            Ok((bg.clone(), vec![Entity::new_no_attrs(bg, HashSet::new())]))
        }
    }
}

fn invalid(e: impl std::fmt::Display) -> PolicyError {
    PolicyError::Validation(e.to_string())
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reference_tests.rs"]
mod reference_tests;
