//! `ApplyBundle` (design/06 §3.13; API-006, API-007, RBAC-005, ENF-023): the checks in order,
//! the spawned critical section under the apply mutex, recovery and the start-up re-hash.
//!
//! Every effect (stage, commit, refresh, gate load, stop, trigger) runs in a task the handler
//! spawns and awaits, so a request deadline or a dropped client cannot stop it half-way.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::policy_ir::{PolicyIr, ProjectName};
use fort_core::runtime::{ApplyId, OpId};
use fort_core::{ActorRef, BundleHash, ProjectId};
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse};
use fort_store::StoreError;
use fort_store::types::{ActiveBundle, StageApply, StoredBundle};
use fort_warden_policy::{BundleSource, Compiled, DiffReport, canonical_bundle, diff};
use tokio::sync::OwnedMutexGuard;
use tonic::Request;

use super::apply_changes::{agent_effects, compare, empty_ir};
use super::apply_env::landlock;
use super::apply_proof::{self, ProofInput};
use super::apply_rbac::{Requirement, authorise, visible_diagnostics};
use super::apply_replay::{self, Envelope, NoChange};
use super::apply_stepup_snapshot::for_apply;
use super::policy::{active, compile_tar, parse_hash, tar_of};
use super::state::Services;
use crate::authz::{DeferredAuthz, call_context};
use crate::convert::diff::{diagnostics, to_proto};
use crate::drain::Drain;
use crate::error::ApiError;

use super::apply_replay::Route;
pub use super::apply_replay::recover_staged;
pub use super::apply_tools::rehash_tool_servers;
pub use commit::rehash_desired;
pub(super) use commit::{Candidate, abort, commit_rows, post_commit, removal_pending};

#[path = "apply_commit.rs"]
mod commit;

/// `PolicyService.ApplyBundle`.
#[allow(
    clippy::too_many_lines,
    reason = "design/06 §3.13's steps in order, one paragraph each"
)]
pub(crate) async fn apply_bundle(
    services: &Arc<Services>,
    request: Request<ApplyBundleRequest>,
) -> Result<ApplyBundleResponse, ApiError> {
    let s = services;
    let (caller, authz) = caller_of(&request)?;
    let mut req = request.into_inner();
    // 1. Size and request id.
    let (tar, request_id, expected) = parse(s, &mut req)?;
    let by = actor_of(&caller);
    // 2. Replay routing; a dry run never replays.
    let allow = req.allow_removals;
    let resume = match routed(s, &req, request_id, &tar, &by, &authz).await? {
        Ok(resume) => resume,
        Err(stored) => return Ok(stored),
    };
    let Checked {
        current,
        compiled,
        report,
        same,
        requirements,
        mut response,
    } = check(s, &caller, authz, tar).await?;
    let candidate = compiled.ir;
    let active_hash = current.as_ref().map(|(a, _, _)| a.bundle_hash);
    if let (true, Some(id)) = (resume, request_id) {
        return apply_replay::replay(s, id, candidate.bundle_hash, by, allow).await;
    }
    // 6. The CAS check (API-006). A keyed request looks itself up again first: a concurrent
    // call with the same id may have committed since step 2 (gate 3 round 8), and then this one
    // is its replay, or `IDEMPOTENCY_MISMATCH` for another bundle, not a conflict.
    if expected != active_hash {
        let keyed = request_id.filter(|_| !req.dry_run);
        return conflict_or_replay(s, keyed, candidate.bundle_hash, by, allow, response).await;
    }
    // 7. A dry run answers the diff, with no lock and no effect.
    if req.dry_run {
        return Ok(response);
    }
    let report_json = fort_warden_policy::diff::to_json(&report);
    // 8. No change: never success without the mutex and a loaded policy.
    if same {
        let stored = current.map(|(_, b, _)| b).ok_or(ApiError::Internal)?;
        let job = NoChange {
            by,
            request_id,
            stored,
            ir: candidate,
            envelope: Envelope::new(report_json, &response, true, allow),
            response,
        };
        return spawned(&s.drain, apply_replay::no_change(s.clone(), job)).await;
    }
    // 6b (O1, API-013): a widening apply needs a proof. It is looked at under the mutex, after
    // the replay lookup and the CAS check, so only what it needs is packed here.
    let proof = (report.widenings > 0).then(|| ProofInput {
        caller: caller.clone(),
        snapshot: for_apply(
            &report,
            &requirements,
            current.as_ref().map(|(_, _, ir)| ir),
            &candidate,
        ),
        requirements,
        bundle: candidate.bundle_hash,
        base: active_hash,
        named: req.step_up_challenge_id.clone(),
    });
    // 9. The critical section, in a task that finishes even if this future is dropped.
    let apply_id = ApplyId::from_ulid(ulid::Ulid::generate());
    response.apply_id = apply_id.to_string();
    let job = Staged {
        apply_id,
        by,
        request_id,
        allow_removals: allow,
        expected,
        tar: compiled.tar,
        active: current.map(|(_, _, ir)| ir),
        envelope: Envelope::new(report_json, &response, false, allow),
        ir: candidate,
        proof,
        response,
    };
    spawned(&s.drain, critical(s.clone(), job)).await
}

/// A failed CAS check: the replay of a concurrent call with the same id that committed since
/// step 2, `IDEMPOTENCY_MISMATCH` when that call had another bundle, else `BUNDLE_CONFLICT`.
pub(super) async fn conflict_or_replay(
    s: &Arc<Services>,
    keyed: Option<OpId>,
    hash: BundleHash,
    by: ActorRef,
    allow_removals: bool,
    response: ApplyBundleResponse,
) -> Result<ApplyBundleResponse, ApiError> {
    let found = match keyed {
        Some(id) => s
            .deps
            .bundles
            .find_apply_by_request(&s.deps.org, &id)
            .await?
            .map(|r| (id, r)),
        None => None,
    };
    match found {
        Some((_, row)) if row.bundle_hash != hash || row.applied_by != by => {
            Err(ApiError::IdempotencyMismatch)
        }
        Some((id, row)) => apply_replay::replay(s, id, row.bundle_hash, by, allow_removals).await,
        None => Err(ApiError::BundleConflict {
            active: response.previous_bundle_hash,
        }),
    }
}

/// Step 2 for a keyed request: `Err(response)` for a finished request, which answers its stored
/// result now; `Ok(true)` when a staged row must be finished after steps 3–5; `Ok(false)` for a
/// new apply.
async fn routed(
    s: &Arc<Services>,
    req: &ApplyBundleRequest,
    request_id: Option<OpId>,
    tar: &[u8],
    by: &ActorRef,
    authz: &DeferredAuthz,
) -> Result<Result<bool, ApplyBundleResponse>, ApiError> {
    let allow_removals = req.allow_removals;
    let Some(id) = request_id.filter(|_| !req.dry_run) else {
        return Ok(Ok(false));
    };
    Ok(
        match apply_replay::route(s, &id, tar, by, allow_removals, authz.clone()).await? {
            Route::New => Ok(false),
            Route::Stored(hash) => {
                Err(apply_replay::replay(s, id, hash, by.clone(), allow_removals).await?)
            }
            Route::Finish => Ok(true),
        },
    )
}

/// Steps 3–5 and the response, for a new apply, a dry run and a resumed replay alike.
struct Checked {
    current: Option<(ActiveBundle, StoredBundle, PolicyIr)>,
    compiled: Compiled,
    report: DiffReport,
    same: bool,
    /// What step 5 required of the caller (empty for a no-change apply); step 6b reuses it.
    requirements: Vec<Requirement>,
    response: ApplyBundleResponse,
}

/// Steps 3–5: compile (only the diagnostics of projects the caller may apply are shown), the
/// capped diff (for display only), and per-diff authorisation (RBAC-005) before any effect.
async fn check(
    s: &Services,
    caller: &Caller,
    authz: DeferredAuthz,
    tar: Vec<u8>,
) -> Result<Checked, ApiError> {
    let current = active(s).await?;
    let active_ir = current.as_ref().map(|(_, _, ir)| ir);
    let compiled = match compile_tar(s, active_ir, tar).await? {
        Ok(c) => c,
        Err(d) => return Err(hidden(s, caller, diagnostics(&d)).await?),
    };
    let candidate = &compiled.ir;
    let empty = empty_ir(candidate);
    let from = active_ir.unwrap_or(&empty);
    let report = diff(from, candidate);
    let active_hash = current.as_ref().map(|(a, _, _)| a.bundle_hash);
    let same = active_hash == Some(candidate.bundle_hash);
    let old_tar = current.as_ref().map(|(_, b, _)| b.source_tar.clone());
    let requirements = authorise(
        s,
        authz,
        old_tar,
        compiled.tar.clone(),
        from,
        candidate,
        same,
    )
    .await?;
    let changes = compare(active_ir, candidate, landlock(&s.config))?;
    let effects = agent_effects(&changes);
    let response = ApplyBundleResponse {
        apply_id: String::new(),
        bundle_hash: candidate.bundle_hash.prefixed(),
        previous_bundle_hash: active_hash.map(|h| h.prefixed()).unwrap_or_default(),
        diff: Some(to_proto(&report, &effects)),
        noop: same,
        diagnostics: diagnostics(&compiled.warnings),
    };
    Ok(Checked {
        current,
        compiled,
        report,
        same,
        requirements,
        response,
    })
}

/// Runs `f` on its own task on `drain` and waits for it; a task that panics is `INTERNAL`, and
/// once shutdown's drain has started nothing runs (`ShuttingDown`).
pub(super) fn spawned<T: Send + 'static>(
    drain: &Drain,
    f: impl Future<Output = Result<T, ApiError>> + Send + 'static,
) -> impl Future<Output = Result<T, ApiError>> + Send + 'static {
    drain.spawned(f)
}

/// The caller and its pending authorisation; a request that bypassed the layer has neither,
/// which fails closed.
pub(super) fn caller_of<T>(r: &Request<T>) -> Result<(Arc<Caller>, DeferredAuthz), ApiError> {
    let caller = call_context(r)?.caller.clone().ok_or(ApiError::Internal)?;
    let authz = r.extensions().get::<DeferredAuthz>().cloned();
    Ok((caller, authz.ok_or(ApiError::Internal)?))
}

/// The archive, the idempotency key and the expected active hash.
type Parsed = (Vec<u8>, Option<OpId>, Option<BundleHash>);

/// Step 1: the archive within `api.max_bundle_bytes`, the `request_id` and the expected hash.
fn parse(s: &Services, req: &mut ApplyBundleRequest) -> Result<Parsed, ApiError> {
    let tar = tar_of(req.bundle.take())?;
    if u64::try_from(tar.len()).unwrap_or(u64::MAX) > s.config.api.max_bundle_bytes {
        return Err(ApiError::TooLarge);
    }
    let request_id = parse_request_id(&req.request_id)?;
    let expected = match req.expected_active_bundle_hash.as_str() {
        "" => None,
        h => Some(parse_hash("expected_active_bundle_hash", h)?),
    };
    Ok((tar, request_id, expected))
}

/// An empty `request_id` is no idempotency; anything else must be a UUID.
pub(super) fn parse_request_id(s: &str) -> Result<Option<OpId>, ApiError> {
    if s.is_empty() {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|_| ApiError::invalid("request_id", "must be a UUID"))
}

/// The caller as an `applies.applied_by`.
pub(super) fn actor_of(c: &Caller) -> ActorRef {
    match (c.principal, &c.via) {
        (CallerPrincipal::Principal { id, .. }, _) => ActorRef::principal(id),
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => {
            ActorRef::break_glass(*uid)
        }
        (CallerPrincipal::BreakGlass, _) => ActorRef::break_glass(0),
    }
}

/// The repo files of a canonical tar; none for no tar (a first apply).
pub(super) fn files_of(
    tar: Option<Vec<u8>>,
) -> Result<Vec<fort_warden_policy::source::layout::BundleFile>, ApiError> {
    let Some(tar) = tar else {
        return Ok(Vec::new());
    };
    let canonical = canonical_bundle(&BundleSource::Tar(tar)).map_err(|_| ApiError::Internal)?;
    Ok(canonical.files)
}

/// The ids of the live projects among `names`; a store error fails the apply.
pub(super) async fn project_ids<'a>(
    s: &Services,
    names: impl Iterator<Item = &'a ProjectName>,
) -> Result<BTreeMap<ProjectName, ProjectId>, ApiError> {
    let mut out = BTreeMap::new();
    for name in names.collect::<BTreeSet<_>>() {
        if let Some(p) = s.deps.projects.resolve(&s.deps.org, name.as_str()).await? {
            out.insert(name.clone(), p.id);
        }
    }
    Ok(out)
}

/// `BUNDLE_INVALID` with the diagnostics of projects where the caller holds `policy:apply`,
/// and how many others are hidden (decision C).
pub(super) async fn hidden(
    s: &Services,
    caller: &Caller,
    diags: Vec<fort_proto::v1::Diagnostic>,
) -> Result<ApiError, ApiError> {
    let names: Vec<ProjectName> = diags
        .iter()
        .filter_map(|d| d.file.strip_prefix("projects/")?.split_once('/'))
        .filter_map(|(p, _)| ProjectName::new(p).ok())
        .collect();
    let ids = project_ids(s, names.iter()).await?;
    let (visible, n) = visible_diagnostics(caller, &*s.authz, diags, &|p| ids.get(p).copied());
    Ok(match n {
        0 => ApiError::Bundle(visible),
        hidden => ApiError::BundleHidden {
            diagnostics: visible,
            hidden,
        },
    })
}

/// The apply mutex, waiting `clamp(request_timeout − 5 s, 1 s, 30 s)` (design/06 §3.13 step
/// 9); a timeout is `ABORTED/BUNDLE_CONFLICT`.
pub(super) async fn lock(s: &Services) -> Result<OwnedMutexGuard<()>, ApiError> {
    let timeout = s.config.api.request_timeout.get();
    let wait = timeout
        .saturating_sub(Duration::from_secs(5))
        .clamp(Duration::from_secs(1), Duration::from_secs(30));
    match tokio::time::timeout(wait, s.apply.clone().lock_owned()).await {
        Ok(guard) => Ok(guard),
        Err(_) => Err(conflict(s).await),
    }
}

/// `BUNDLE_CONFLICT` with the active hash now (a read error is that error).
pub(super) async fn conflict(s: &Services) -> ApiError {
    match s.deps.bundles.active(&s.deps.org).await {
        Ok(a) => ApiError::BundleConflict {
            active: a.map(|a| a.bundle_hash.prefixed()).unwrap_or_default(),
        },
        Err(e) => e.into(),
    }
}

/// The CAS check again, under the mutex.
pub(super) async fn check_cas(s: &Services, expected: Option<BundleHash>) -> Result<(), ApiError> {
    let now = s.deps.bundles.active(&s.deps.org).await?;
    if now.map(|a| a.bundle_hash) == expected {
        Ok(())
    } else {
        Err(conflict(s).await)
    }
}

/// A new apply, ready for the critical section.
struct Staged {
    apply_id: ApplyId,
    by: ActorRef,
    request_id: Option<OpId>,
    /// The request's `allow_removals` (API-012).
    allow_removals: bool,
    expected: Option<BundleHash>,
    tar: Vec<u8>,
    active: Option<PolicyIr>,
    ir: PolicyIr,
    envelope: Envelope,
    /// Step 6b's input; `Some` exactly when the diff widens.
    proof: Option<ProofInput>,
    response: ApplyBundleResponse,
}

/// Steps 9–13 under the mutex: stage, commit, refresh, rebuild, load, trigger.
#[allow(
    clippy::too_many_lines,
    reason = "the critical section's steps in order, one paragraph each"
)]
async fn critical(s: Arc<Services>, st: Staged) -> Result<ApplyBundleResponse, ApiError> {
    let _guard = lock(&s).await?;
    let hash = st.ir.bundle_hash;
    if let Some(id) = st.request_id
        && s.deps
            .bundles
            .find_apply_by_request(&s.deps.org, &id)
            .await?
            .is_some()
    {
        return apply_replay::replay_locked(&s, id, hash, &st.by, st.allow_removals).await;
    }
    check_cas(&s, st.expected).await?;
    // 6b (API-013): the proof of a widening apply. Nothing is spent yet: the stage spends it.
    let proof = apply_proof::admit(&s, st.proof).await?;
    let authorised_by = proof.as_ref().map(|p| p.authorised_by.clone());
    let bundle = commit::stored_bundle(&s, st.tar, &st.ir, &st.by).await?;
    // The removal guard (API-012) runs here, before anything is staged.
    let candidate = Candidate {
        apply_id: st.apply_id,
        active: st.active.as_ref(),
        ir: &st.ir,
        bundle: &bundle,
        by: &st.by,
        allow_removals: st.allow_removals,
        authorised_by: authorised_by.clone(),
    };
    let commit = commit_rows(&s, candidate).await?;
    // A pre-approval's approver is checked again only now, after the work above, so one disabled
    // or unbound while the artefacts were built does not authorise the apply (RBAC-005).
    if let Some(p) = &proof {
        p.recheck_approver(&s).await?;
    }
    // Read the clock only now, after the work above: the stage checks the proof's expiry against
    // this reading (API-013, AUTH-019), so a proof that ran out while the artefacts were built
    // is refused, not spent.
    let now = s.clock.now();
    let stage = StageApply {
        apply_id: st.apply_id,
        org_id: s.deps.org.clone(),
        bundle,
        expected_active: st.expected,
        applied_by: st.by.clone(),
        request_id: st.request_id,
        diff_json: st.envelope.with_authorised_by(authorised_by).encode()?,
        diff_version: Envelope::VERSION,
        now,
        step_up_use: proof.as_ref().map(|p| p.use_.clone()),
    };
    match s.deps.bundles.stage_apply(stage).await {
        Ok(_) => {}
        Err(StoreError::Constraint("applies_request")) if st.request_id.is_some() => {
            let id = st.request_id.ok_or(ApiError::Internal)?;
            return apply_replay::replay_locked(&s, id, hash, &st.by, st.allow_removals).await;
        }
        Err(StoreError::Conflict) => return Err(conflict(&s).await),
        // The store refused the proof (spent, expired or changed since step 6b): nothing staged.
        Err(StoreError::Constraint("step_up_use")) => {
            return Err(match &proof {
                Some(p) => apply_proof::spent(&s, p).await,
                None => ApiError::Internal,
            });
        }
        Err(e) => return Err(e.into()),
    }
    let ids = match commit::commit_retrying(&s, commit).await {
        Ok(ids) => ids,
        // Left staged: a replay or start-up recovery finishes it.
        Err(StoreError::Busy) => return Err(ApiError::StoreBusy),
        // The mutex and the CAS check rule out a CAS conflict: a name re-added while its
        // earlier row is still being removed (S9, R55).
        Err(StoreError::Conflict) => {
            abort(&s, st.apply_id, "removal_pending").await;
            return Err(removal_pending());
        }
        Err(e) => {
            abort(&s, st.apply_id, "commit_failed").await;
            return Err(e.into());
        }
    };
    post_commit(&s, hash, st.apply_id, st.ir, ids).await?;
    Ok(st.response)
}
