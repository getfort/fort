//! `RotateProvider` (design/08 §3.3; M10c C1, C5, C7, C8). The handler reads the stream, takes
//! the provider's lock and the request record, picks the rotation, then runs it on a task of
//! its own (`provider_rotate_job`):
//!
//! - API key or static AWS keys: `Static`, each sandbox's outcome reported;
//! - a refresh mode with unchanged parameters and no secret: `RefreshRotate`;
//! - otherwise, and always while an interrupted reconfigure is pending: `RefreshReconfigure`.
//!
//! Only `role_arn`, `external_id`, `session_name` and `client_email` may change, and a change
//! must leave the rendered profile as it is.

use std::sync::Arc;

use fort_core::provider::{CredentialMode as M, ProviderName, ProviderParams as P, ProviderStatus};
use fort_core::runtime::OpId;
use fort_proto::v1::{RotateHeader, RotateProviderRequest, RotateProviderResponse, RotationKind};
use fort_store::types::ProviderRow;
use serde_json::Value;
use tonic::{Request, Streaming};

use super::agent_keyed::{self as keyed, Keyed, STORE_DEADLINE};
use super::provider::ProviderApi;
use super::provider_checks::{identity_rules, lint_gate, parse_params, secrets_match};
use super::provider_collect::{Field, Secrets, collect};
use super::provider_ops::recovery_pending;
use super::provider_register::target;
use super::provider_rotate_job::{RotateJob, replay};
use super::state::Services;
use crate::convert::provider::RECONFIGURE_INTERRUPTED;
use crate::error::ApiError;

/// `RotateProvider`'s record method.
pub(super) const ROTATE: &str = "fort.v1.ProviderService/RotateProvider";

fn bad(field: &str, description: &str) -> ApiError {
    ApiError::invalid(field, description)
}

/// What a rotation does: its kind and the parameters it stores.
pub(super) struct Plan {
    pub(super) kind: RotationKind,
    pub(super) params: P,
}

/// `new` differs from `old` only in the refresh identity.
fn identity_only(old: &P, new: &P) -> bool {
    let mut same = old.clone();
    match (&mut same, new) {
        (
            P::Bedrock {
                role_arn,
                external_id,
                session_name,
                ..
            },
            P::Bedrock {
                role_arn: r,
                external_id: x,
                session_name: n,
                ..
            },
        ) => {
            role_arn.clone_from(r);
            external_id.clone_from(x);
            session_name.clone_from(n);
        }
        (
            P::Vertex { client_email, .. },
            P::Vertex {
                client_email: e, ..
            },
        ) => {
            client_email.clone_from(e);
        }
        _ => {}
    }
    same == *new
}

/// The rotation `h` and `secrets` ask of `row` (see the module doc), or why not.
fn plan(row: &ProviderRow, h: &RotateHeader, secrets: &Secrets) -> Result<Plan, ApiError> {
    let r = &row.record;
    let interrupted = match &r.status {
        ProviderStatus::Ready {} => false,
        ProviderStatus::Degraded { recovery } => recovery == RECONFIGURE_INTERRUPTED,
        _ => {
            return Err(ApiError::Precondition {
                reason: "provider_not_ready",
                message: "only a ready or degraded provider is rotated",
            });
        }
    };
    let params = match &h.params {
        Some(raw) => parse_params(r.kind, raw)?,
        None => r.params.clone(),
    };
    if !identity_only(&r.params, &params) {
        return Err(bad(
            "header.params",
            "only role_arn, external_id, session_name and client_email may change",
        ));
    }
    identity_rules(r.mode, &params)?;
    let sent = !secrets.fields().is_empty();
    let kind = match r.mode {
        M::None => {
            return Err(ApiError::Precondition {
                reason: "nothing_to_rotate",
                message: "a provider without a credential has nothing to rotate",
            });
        }
        M::ApiKey | M::AwsStaticKeys => {
            secrets_match(r.mode, secrets)?;
            RotationKind::StaticUpdate
        }
        M::AwsAssumeRole | M::AwsAssumeRoleSourceKeys | M::GcpServiceAccount => {
            if sent {
                secrets_match(r.mode, secrets)?;
            }
            if !interrupted && !sent && params == r.params {
                RotationKind::RefreshRotate
            } else {
                RotationKind::RefreshReconfigure
            }
        }
    };
    // The gateway's refresh needs its secret material again on every reconfigure.
    let needs = [Field::AwsSecretAccessKey, Field::GcpPrivateKey];
    let material = matches!(r.mode, M::AwsAssumeRoleSourceKeys | M::GcpServiceAccount);
    if kind == RotationKind::RefreshReconfigure
        && material
        && !needs.iter().any(|f| secrets.fields().contains(f))
    {
        return Err(bad(
            "secret.field",
            "a reconfigure needs the secret material again",
        ));
    }
    Ok(Plan { kind, params })
}

fn stored(r: Result<Option<Value>, Keyed>) -> Result<Option<RotateProviderResponse>, ApiError> {
    match r {
        Ok(Some(v)) => replay(&v).map(Some),
        Ok(None) => Ok(None),
        Err(Keyed::Down) => Err(ApiError::StoreBusy),
        Err(Keyed::Api(e)) => Err(e),
    }
}

/// A rotation may change the credentials only: the new parameters must render the profile the
/// provider already serves.
fn same_profile(
    s: &Services,
    record: &fort_core::provider::ProviderRecord,
    params: &fort_core::provider::ProviderParams,
) -> Result<(), ApiError> {
    let check = fort_core::provider::ProviderRecord {
        params: params.clone(),
        ..record.clone()
    };
    let rendered = s
        .deps
        .profiles
        .render(&check)
        .map_err(|_| ApiError::Internal)?;
    if rendered.sha256 != record.profile_sha256 {
        return Err(ApiError::Precondition {
            reason: "rotation_changes_profile",
            message: "these parameters would change the provider's profile; register it again",
        });
    }
    Ok(())
}

/// `RotateProvider`: see the module doc.
pub(super) async fn rotate(
    api: &ProviderApi,
    s: &Arc<Services>,
    r: Request<Streaming<RotateProviderRequest>>,
) -> Result<RotateProviderResponse, ApiError> {
    let (project_id, by) = target(&r)?;
    let max = usize::try_from(s.config.providers.max_secret_bytes).unwrap_or(usize::MAX);
    let (header, secrets) = collect(r.into_inner(), max).await?;
    // The layer checked the scope on this same first frame; the handler binds to its answer.
    if s.scopes.project(&header.project).await? != Some(project_id) {
        return Err(ApiError::Forbidden(Vec::new()));
    }
    let rid: OpId = header
        .request_id
        .parse()
        .map_err(|_| bad("header.request_id", "must be a UUID"))?;
    let name = ProviderName::new(header.name.as_str())
        .map_err(|_| bad("header.name", "not a valid provider name"))?;
    // The header only, `request_id` cleared: secrets are never hashed (C1).
    let key = keyed::key(rid, ROTATE, &header, |h| h.request_id.clear());
    let guard = api.inner.locks.try_lock(project_id, &name)?;
    let (requests, now) = (&api.inner.requests, s.clock.now());
    if let Some(done) = stored(keyed::lookup(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    let row = s.deps.providers.get_by_name(&project_id, &name).await?;
    let row = row.ok_or(ApiError::NotFound)?;
    lint_gate(&api.inner.lint.borrow(), row.record.mode)?;
    let plan = plan(&row, &header, &secrets)?;
    same_profile(s, &row.record, &plan.params)?;
    let project = s
        .deps
        .projects
        .resolve(&s.deps.org, &project_id.to_string())
        .await?;
    let project = project.ok_or(ApiError::NotFound)?;
    recovery_pending(api, &row.record, &project.workspace).await?;
    let admitted = s.drain.admit()?; // before anything durable (gate 3 round 3)
    if let Some(done) = stored(keyed::reserve(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    let job = RotateJob {
        api: api.clone(),
        s: s.clone(),
        key,
        by,
        row,
        plan,
        project,
        guard,
    };
    admitted.run(job.run(secrets)).await
}
