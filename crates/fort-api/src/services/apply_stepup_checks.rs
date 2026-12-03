//! The checks and routes of `BeginApplyStepUp` (O1, AUTH-019): the diff, the challenger's cap and
//! begin rate, and the start of either route (the OIDC device flow, or the waiting local row).
//! Split from `apply_stepup` to keep that file's size; no behaviour of its own.

use std::sync::Arc;

use fort_core::identity::Caller;
use fort_core::stepup::ApplyPurpose;
use fort_core::{ActorRef, BundleHash, ChallengeId, TimestampMs};
use fort_proto::v1::BeginApplyStepUpRequest;
use fort_warden_policy::diff;

use super::apply::hidden;
use super::apply_changes::empty_ir;
use super::apply_rbac::authorise;
use super::apply_stepup::{Inner, MAX_OPEN, open_challenges, start};
use super::apply_stepup_local::{Route, local_row, resolve_approver, start_local};
use super::apply_stepup_snapshot::{Snapshot, for_apply};
use super::policy::{active, compile_tar, parse_hash, tar_of};
use crate::authz::DeferredAuthz;
use crate::error::ApiError;

/// What a started route gives the response.
pub(super) type Started = (
    fort_store::types::ApplyStepUp,
    (String, String),
    String,
    Option<prost_types::Duration>,
);

/// What the diff checks of a begin found.
pub(super) struct Checked {
    pub(super) bundle: BundleHash,
    pub(super) base: Option<BundleHash>,
    pub(super) snapshot: Snapshot,
    pub(super) base_ir: String,
    pub(super) new_ir: String,
}

impl Inner {
    /// Step 3: compile, diff, authorise, and the checks that follow, in order.
    pub(super) async fn diff_checks(
        &self,
        caller: &Caller,
        authz: DeferredAuthz,
        mut req: BeginApplyStepUpRequest,
    ) -> Result<Checked, ApiError> {
        let s = &self.services;
        let tar = tar_of(req.bundle.take())?;
        if u64::try_from(tar.len()).unwrap_or(u64::MAX) > s.config.api.max_bundle_bytes {
            return Err(ApiError::TooLarge);
        }
        let expected = match req.expected_active_bundle_hash.as_str() {
            "" => None,
            h => Some(parse_hash("expected_active_bundle_hash", h)?),
        };
        let current = active(s).await?;
        let active_ir = current.as_ref().map(|(_, _, ir)| ir);
        let compiled = match compile_tar(s, active_ir, tar).await? {
            Ok(c) => c,
            Err(d) => return Err(hidden(s, caller, crate::convert::diff::diagnostics(&d)).await?),
        };
        let candidate = &compiled.ir;
        let empty = empty_ir(candidate);
        let from = active_ir.unwrap_or(&empty);
        let report = diff(from, candidate);
        let base = current.as_ref().map(|(a, _, _)| a.bundle_hash);
        let same = base == Some(candidate.bundle_hash);
        let old_tar = current.as_ref().map(|(_, b, _)| b.source_tar.clone());
        let reqs = authorise(
            s,
            authz,
            old_tar,
            compiled.tar.clone(),
            from,
            candidate,
            same,
        )
        .await?;
        if same || report.widenings == 0 {
            return Err(ApiError::Precondition {
                reason: "no_widening",
                message: "the bundle widens nothing, so it needs no step-up",
            });
        }
        if expected != base {
            return Err(ApiError::BundleConflict {
                active: base.map(|h| h.prefixed()).unwrap_or_default(),
            });
        }
        let base_ir = current.as_ref().map(|(_, _, ir)| ir.ir_hash);
        let snapshot = for_apply(&report, &reqs, active_ir, candidate).map_err(|_| {
            ApiError::Precondition {
                reason: "summary_too_large",
                message: "the diff is too large to confirm in one step-up",
            }
        })?;
        Ok(Checked {
            bundle: candidate.bundle_hash,
            base,
            snapshot,
            base_ir: base_ir.map(|h| h.to_string()).unwrap_or_default(),
            new_ir: candidate.ir_hash.to_string(),
        })
    }

    /// The challenger's open challenges (at most [`MAX_OPEN`]) and the begin rate.
    pub(super) async fn admit(
        &self,
        challenger: &ActorRef,
        now: TimestampMs,
    ) -> Result<(), ApiError> {
        if self.repo.open_count(challenger, now).await? >= MAX_OPEN {
            return Err(open_challenges());
        }
        let limit = self
            .approvals
            .config
            .approvals
            .begin_rate_per_principal_per_min;
        if !self
            .approvals
            .rate
            .admit(challenger, self.approvals.clock.monotonic(), limit)
        {
            return Err(ApiError::Exhausted {
                reason: "begin_rate",
                retry_after: Some(60),
            });
        }
        Ok(())
    }

    /// Step 4: the device flow or the waiting local row, in a task the pollers own. The answer
    /// is the stored row, the two verification addresses, the user code and the poll interval.
    pub(super) async fn start_route(
        self: &Arc<Self>,
        route: Route,
        checked: &Checked,
        purpose: ApplyPurpose,
        challenger: ActorRef,
        now: TimestampMs,
    ) -> Result<Started, ApiError> {
        let task = self.approvals.parts.tasks.clone();
        let api = Arc::clone(self);
        match route {
            Route::Oidc(principal) => {
                let setup = self.setup(checked, purpose, principal, challenger).await?;
                let (row, start) = task
                    .spawn(async move { start(api, setup).await })
                    .await
                    .map_err(|_| ApiError::Internal)??;
                Ok((
                    row,
                    (
                        start.verification_uri,
                        start.verification_uri_complete.unwrap_or_default(),
                    ),
                    start.user_code,
                    prost_types::Duration::try_from(start.interval).ok(),
                ))
            }
            Route::Local(login) => {
                // Only now the approver (RBAC-005 at begin; again at confirm and at use).
                let id = ChallengeId::from_ulid(ulid::Ulid::generate());
                let approver =
                    resolve_approver(&self.services, &login, &checked.snapshot.requirements, id)
                        .await?;
                let a = &self.approvals;
                let expires = now.saturating_add(a.config.step_up.oidc.challenge_max_ttl.get());
                let nonce = a.nonce.draw()?;
                let row = local_row(checked, id, &approver, challenger, nonce, (now, expires));
                let row = task
                    .spawn(async move { start_local(api, row).await })
                    .await
                    .map_err(|_| ApiError::Internal)??;
                let uri = self.confirmation_url(row.id);
                Ok((row, (String::new(), uri), String::new(), None))
            }
        }
    }
}
