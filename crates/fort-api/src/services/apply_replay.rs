//! `ApplyBundle`'s replay (API-007), the no-change apply, the staged-row finisher and start-up
//! recovery (API-006), and the stored-response envelope.
//!
//! `applies.diff_json` at `diff_version = 1` is the envelope `{"diff": <design/01 diff>,
//! "response_pb": <base64url of the prost-encoded ApplyBundleResponse>, "noop": bool}`. A
//! replay returns the stored response byte for byte; a row that does not decode is `INTERNAL`,
//! never a recompiled answer. `abort_reason = "noop"` marks a keyed no-change apply.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::AuthorisedBy;
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::{ApplyId, OpId};
use fort_core::{ActorRef, BundleHash};
use fort_proto::v1::ApplyBundleResponse;
use fort_store::StoreError;
use fort_store::types::{ApplyRecord, ApplyState, Desired, StageApply, StoredBundle};
use prost::Message;

use super::apply::{
    Candidate, abort, check_cas, commit_rows, conflict, lock, post_commit, project_ids,
    removal_pending, spawned,
};
use super::apply_rbac::no_change_requirements;
use super::apply_tools;
use super::policy::{active, blocking, decode_ir};
use super::state::{Services, ServicesHandle};
use crate::authz::DeferredAuthz;
use crate::error::ApiError;

/// `abort_reason` of a keyed no-change apply.
const NOOP: &str = "noop";

/// The stored result of one apply (`diff_version = 1`).
#[derive(Clone, Debug)]
pub(super) struct Envelope {
    diff: serde_json::Value,
    response_pb: String,
    noop: bool,
    /// The request's `allow_removals` (API-012); a row without the key reads `false`.
    allow_removals: bool,
    /// How a widening apply was authorised (O1): the proof's evidence, kept so a replay that
    /// finishes this row and start-up recovery write the same `bundle_applied`; a row without
    /// the key reads `None`.
    authorised_by: Option<AuthorisedBy>,
}

impl Envelope {
    /// `applies.diff_version` of this envelope.
    pub(super) const VERSION: u32 = 1;

    pub(super) fn new(
        diff: serde_json::Value,
        response: &ApplyBundleResponse,
        noop: bool,
        allow_removals: bool,
    ) -> Self {
        Self {
            diff,
            response_pb: URL_SAFE_NO_PAD.encode(response.encode_to_vec()),
            noop,
            allow_removals,
            authorised_by: None,
        }
    }

    /// This envelope with the evidence of the proof its apply spends.
    pub(super) fn with_authorised_by(mut self, by: Option<AuthorisedBy>) -> Self {
        self.authorised_by = by;
        self
    }

    pub(super) fn encode(&self) -> Result<String, ApiError> {
        let mut v = serde_json::json!({
            "diff": self.diff,
            "response_pb": self.response_pb,
            "noop": self.noop,
            "allow_removals": self.allow_removals,
        });
        if let (Some(by), Some(map)) = (&self.authorised_by, v.as_object_mut()) {
            let value = serde_json::to_value(by).map_err(|_| ApiError::Internal)?;
            map.insert("authorised_by".to_owned(), value);
        }
        serde_json::to_string(&v).map_err(|_| ApiError::Internal)
    }

    /// The envelope of `row`; another version or a malformed one is `INTERNAL`.
    fn of(row: &ApplyRecord) -> Result<Self, ApiError> {
        if row.diff_version != Self::VERSION {
            return Err(ApiError::Internal);
        }
        let mut v: serde_json::Value =
            serde_json::from_str(&row.diff_json).map_err(|_| ApiError::Internal)?;
        let (Some(diff), Some(serde_json::Value::String(response_pb)), Some(noop)) = (
            v.get_mut("diff").map(serde_json::Value::take),
            v.get_mut("response_pb").map(serde_json::Value::take),
            v.get("noop").and_then(serde_json::Value::as_bool),
        ) else {
            return Err(ApiError::Internal);
        };
        // Absent (a row from before API-012) is "not confirmed", never "confirmed".
        let allow_removals = v
            .get("allow_removals")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        // Absent is "none"; present but unreadable is an error, never "none".
        let authorised_by = match v.get_mut("authorised_by").map(serde_json::Value::take) {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(serde_json::from_value(value).map_err(|_| ApiError::Internal)?),
        };
        Ok(Self {
            diff,
            response_pb,
            noop,
            allow_removals,
            authorised_by,
        })
    }

    /// The stored response, byte for byte.
    fn response(&self) -> Result<ApplyBundleResponse, ApiError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.response_pb)
            .map_err(|_| ApiError::Internal)?;
        ApplyBundleResponse::decode(bytes.as_slice()).map_err(|_| ApiError::Internal)
    }
}

fn aborted() -> ApiError {
    ApiError::Precondition {
        reason: "apply_aborted",
        message: "the apply with this request_id was aborted",
    }
}

/// Step 2: routes a keyed request whose `request_id` has a row. Authorisation comes first:
/// the caller must be the row's `applied_by` and still hold `policy:apply` somewhere. An answer
/// with no effect is the `Err`; `Ok(true)` means "resume after steps 3–5 authorise", `Ok(false)`
/// that there is no row.
pub(super) async fn route(
    s: &Services,
    id: &OpId,
    tar: &[u8],
    by: &ActorRef,
    allow_removals: bool,
    authz: DeferredAuthz,
) -> Result<Route, ApiError> {
    let Some(row) = s
        .deps
        .bundles
        .find_apply_by_request(&s.deps.org, id)
        .await?
    else {
        return Ok(Route::New);
    };
    if row.applied_by != *by {
        return Err(ApiError::IdempotencyMismatch);
    }
    let stored = s
        .deps
        .bundles
        .get(&row.bundle_hash)
        .await?
        .ok_or(ApiError::Internal)?;
    let ir = decode_ir(&stored)?;
    let ids = project_ids(s, ir.projects.keys()).await?;
    authz.require_any(&no_change_requirements(&ir, &|n| ids.get(n).copied()))?;
    let source = fort_warden_policy::BundleSource::Tar(tar.to_vec());
    let hash = blocking(move || fort_warden_policy::bundle_hash(&source)).await?;
    if hash.ok() != Some(row.bundle_hash) {
        return Err(ApiError::IdempotencyMismatch);
    }
    // `allow_removals` is part of the request's identity (API-012, API-007).
    let envelope = Envelope::of(&row)?;
    if envelope.allow_removals != allow_removals {
        return Err(ApiError::IdempotencyMismatch);
    }
    match row.state {
        ApplyState::Aborted if row.abort_reason != NOOP => Err(aborted()),
        // Only a staged row that is not a noop still activates a bundle: that is a new
        // apply's authority, so it resumes after steps 3–5.
        ApplyState::Staged if !envelope.noop => Ok(Route::Finish),
        // A finished request (or a noop whose abort failed) answers its stored result. It is
        // not re-checked against today's active bundle, which a retry does not revert.
        _ => Ok(Route::Stored(row.bundle_hash)),
    }
}

/// What [`route`] found for a request id.
pub(super) enum Route {
    /// No row: a new apply.
    New,
    /// A finished request: its stored result, under the mutex.
    Stored(BundleHash),
    /// A staged row left by busy retries: finished after steps 3–5 authorise the caller.
    Finish,
}

/// A replay with an effect, after steps 3–5: takes the mutex in a spawned task, then
/// [`replay_locked`].
pub(super) async fn replay(
    s: &Arc<Services>,
    id: OpId,
    hash: BundleHash,
    by: ActorRef,
    allow_removals: bool,
) -> Result<ApplyBundleResponse, ApiError> {
    let s = s.clone();
    let drain = s.drain.clone();
    spawned(&drain, async move {
        let _guard = lock(&s).await?;
        replay_locked(&s, id, hash, &by, allow_removals).await
    })
    .await
}

/// The replay with the mutex held: the row is read again, and the branch chosen from that
/// state (the original call may have finished it while this one waited).
pub(super) async fn replay_locked(
    s: &Services,
    id: OpId,
    hash: BundleHash,
    by: &ActorRef,
    allow_removals: bool,
) -> Result<ApplyBundleResponse, ApiError> {
    let row = s
        .deps
        .bundles
        .find_apply_by_request(&s.deps.org, &id)
        .await?
        .ok_or(ApiError::Internal)?;
    if row.applied_by != *by || row.bundle_hash != hash {
        return Err(ApiError::IdempotencyMismatch);
    }
    let envelope = Envelope::of(&row)?;
    if envelope.allow_removals != allow_removals {
        return Err(ApiError::IdempotencyMismatch);
    }
    match row.state {
        ApplyState::Committed => {}
        ApplyState::Aborted if row.abort_reason == NOOP => {}
        ApplyState::Aborted => return Err(aborted()),
        // A keyed no-change apply whose abort failed: abort it, never commit it.
        ApplyState::Staged if envelope.noop => {
            s.deps
                .bundles
                .abort_apply(row.id, NOOP, s.clock.now())
                .await?;
        }
        ApplyState::Staged => finish(s, &row, &envelope).await?,
    }
    fresh(s).await?;
    envelope.response()
}

/// Finishes an apply left staged after busy retries, as recovery does, then steps 4a–9.
async fn finish(s: &Services, row: &ApplyRecord, envelope: &Envelope) -> Result<(), ApiError> {
    let stored = s
        .deps
        .bundles
        .get(&row.bundle_hash)
        .await?
        .ok_or(ApiError::Internal)?;
    let ir = decode_ir(&stored)?;
    let current = active(s).await?;
    if current.as_ref().map(|(a, _, _)| a.bundle_hash) != row.previous_hash {
        abort(s, row.id, "conflict").await;
        return Err(conflict(s).await);
    }
    let active_ir = current.as_ref().map(|(_, _, ir)| ir);
    let candidate = Candidate {
        apply_id: row.id,
        active: active_ir,
        ir: &ir,
        bundle: &stored,
        by: &row.applied_by,
        allow_removals: envelope.allow_removals,
        authorised_by: envelope.authorised_by.clone(),
    };
    let rebuilt = commit_rows(s, candidate).await;
    let commit = match rebuilt {
        Ok(c) => c,
        // A removal the stored request never confirmed (a row from before API-012): it can
        // never commit, so abort it (API-012).
        Err(e @ ApiError::Removal(_)) => {
            abort(s, row.id, "removal_not_confirmed").await;
            return Err(e);
        }
        // A widening row with no proof (staged before O1, or never given one): it can never
        // commit, so abort it (API-013).
        Err(e @ ApiError::StepUp(_)) => {
            abort(s, row.id, "step_up_missing").await;
            return Err(e);
        }
        // A provider deleted since it was staged: the staged apply can never commit (M10c).
        Err(
            e @ ApiError::Precondition {
                reason: "provider_unavailable",
                ..
            },
        ) => {
            abort(s, row.id, "provider_unavailable").await;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match s.deps.bundles.commit_apply(commit).await {
        Ok((_, ids)) => post_commit(s, row.bundle_hash, row.id, ir, ids).await,
        Err(StoreError::Busy) => Err(ApiError::ApplyInProgress),
        Err(e) => {
            abort(s, row.id, "conflict").await;
            let now = s.deps.bundles.active(&s.deps.org).await?;
            match e {
                _ if now.map(|a| a.bundle_hash) != row.previous_hash => Err(conflict(s).await),
                StoreError::Conflict => Err(removal_pending()),
                e => Err(e.into()),
            }
        }
    }
}

/// Before a stored answer: the tool refresh while `tools_fresh` is clear (`INTERNAL` on
/// failure), then the reload while `policy_loaded` is clear (`PolicyNotLoaded` on failure).
async fn fresh(s: &Services) -> Result<(), ApiError> {
    if !s.tools_fresh() {
        let (_, _, ir) = active(s).await?.ok_or(ApiError::Internal)?;
        apply_tools::refresh(s, &ir)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    if !s.policy_loaded() {
        reload(s).await?;
    }
    Ok(())
}

/// Loads the store's active bundle into the gate again (after a failed load, decision A has
/// stopped every agent; the stops stay). Its inputs come from the store, never a cached load.
async fn reload(s: &Services) -> Result<(), ApiError> {
    let (hash, apply_id, ir, ids) = load_inputs(s)
        .await
        .map_err(|_| ApiError::PolicyNotLoaded)?;
    s.deps.forbidden.rebuild(Some(&ir));
    let gate = &s.deps.gate;
    if gate
        .load_bundle(hash, apply_id, Arc::new(ir), Arc::new(ids))
        .await
        .is_err()
    {
        return Err(ApiError::PolicyNotLoaded);
    }
    s.set_policy_loaded(true);
    s.deps.reconcile.enqueue_all();
    s.feed.notify_one();
    Ok(())
}

/// The active bundle's hash, apply id, IR and the ids of its present agents outside
/// `fort-probe`.
async fn load_inputs(s: &Services) -> Result<(BundleHash, ApplyId, PolicyIr, AgentIds), ApiError> {
    let (a, _, ir) = active(s).await?.ok_or(ApiError::PolicyNotLoaded)?;
    let ids: AgentIds = s
        .deps
        .agents
        .desired_all()
        .await?
        .into_iter()
        .filter(|r| r.desired == Desired::Present && !r.agent.project_name.is_probe())
        .map(|r| (r.agent.key(), r.agent))
        .collect();
    Ok((a.bundle_hash, a.apply_id, ir, ids))
}

/// A no-change apply, ready for [`no_change`].
pub(super) struct NoChange {
    pub(super) by: ActorRef,
    pub(super) request_id: Option<OpId>,
    /// The active bundle, which is the candidate.
    pub(super) stored: StoredBundle,
    pub(super) ir: PolicyIr,
    pub(super) envelope: Envelope,
    pub(super) response: ApplyBundleResponse,
}

/// Step 8, in a spawned task: under the mutex (so it waits for an apply of this bundle still
/// loading the gate), the replay lookup and the CAS check again, the refresh and the reload
/// when needed, then a keyed request records its key (stage, then abort `noop`).
pub(super) async fn no_change(
    s: Arc<Services>,
    job: NoChange,
) -> Result<ApplyBundleResponse, ApiError> {
    let _guard = lock(&s).await?;
    let hash = job.ir.bundle_hash;
    if let Some(id) = job.request_id
        && s.deps
            .bundles
            .find_apply_by_request(&s.deps.org, &id)
            .await?
            .is_some()
    {
        return replay_locked(&s, id, hash, &job.by, job.envelope.allow_removals).await;
    }
    check_cas(&s, Some(hash)).await?;
    if !s.tools_fresh() {
        apply_tools::refresh(&s, &job.ir)
            .await
            .map_err(|_| ApiError::Internal)?;
    }
    if !s.policy_loaded() {
        reload(&s).await?;
    }
    let Some(id) = job.request_id else {
        return Ok(job.response);
    };
    let apply_id = ApplyId::from_ulid(ulid::Ulid::generate());
    let stage = StageApply {
        apply_id,
        org_id: s.deps.org.clone(),
        bundle: job.stored,
        expected_active: Some(hash),
        applied_by: job.by.clone(),
        request_id: Some(id),
        diff_json: job.envelope.encode()?,
        diff_version: Envelope::VERSION,
        now: s.clock.now(),
        step_up_use: None,
    };
    match s.deps.bundles.stage_apply(stage).await {
        Ok(_) => {}
        Err(StoreError::Constraint("applies_request")) => {
            return replay_locked(&s, id, hash, &job.by, job.envelope.allow_removals).await;
        }
        Err(StoreError::Conflict) => return Err(conflict(&s).await),
        Err(e) => return Err(e.into()),
    }
    s.deps
        .bundles
        .abort_apply(apply_id, NOOP, s.clock.now())
        .await?;
    Ok(job.response)
}

/// Start-up recovery (design/06 §3.2 step 7, API-006, for M08i): each staged apply is
/// committed when its bundle and envelope are stored, otherwise aborted. A conflicting one is
/// aborted, and a keyed no-change row (`noop`) is aborted, never committed. No gate load: the
/// start-up loads the gate afterwards. Returns how many rows were finished.
pub async fn recover_staged(handle: &ServicesHandle) -> Result<u32, ApiError> {
    let s = &*handle.0;
    let mut n: u32 = 0;
    for row in s.deps.bundles.staged_applies().await? {
        recover_row(s, &row).await?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// One staged row: committed, or aborted when it can never commit. `Err` only for what the next
/// start-up should try again (a busy or failing store).
async fn recover_row(s: &Services, row: &ApplyRecord) -> Result<(), ApiError> {
    let envelope = Envelope::of(row);
    let stored = s.deps.bundles.get(&row.bundle_hash).await?;
    let (Ok(envelope), Some(stored)) = (envelope, stored) else {
        return drop_row(s, row, "recovery").await;
    };
    if envelope.noop {
        return drop_row(s, row, NOOP).await;
    }
    let current = active(s).await?;
    // A row staged against another active bundle is stale: abort it before rebuilding its
    // rows, whose inputs (a credential B removed, say) may no longer exist (as `finish`).
    if current.as_ref().map(|(a, _, _)| a.bundle_hash) != row.previous_hash {
        return drop_row(s, row, "conflict").await;
    }
    let active_ir = current.as_ref().map(|(_, _, ir)| ir);
    let rebuilt = match decode_ir(&stored) {
        Ok(ir) => {
            let candidate = Candidate {
                apply_id: row.id,
                active: active_ir,
                ir: &ir,
                bundle: &stored,
                by: &row.applied_by,
                allow_removals: envelope.allow_removals,
                authorised_by: envelope.authorised_by.clone(),
            };
            commit_rows(s, candidate).await
        }
        Err(e) => Err(e),
    };
    let commit = match rebuilt {
        Ok(c) => c,
        // A busy store is tried again at the next start-up. Anything else cannot be rebuilt
        // (a credential deleted since it was staged, say) and would fail every start-up at
        // this row: abort it (gate 3 round 7).
        Err(ApiError::StoreBusy) => return Err(ApiError::StoreBusy),
        // A widening row with no proof can never commit (API-013).
        Err(ApiError::StepUp(_)) => return drop_row(s, row, "step_up_missing").await,
        Err(_) => return drop_row(s, row, "recovery").await,
    };
    match s.deps.bundles.commit_apply(commit).await {
        Ok(_) => Ok(()),
        Err(StoreError::Conflict) => drop_row(s, row, "conflict").await,
        Err(e) => Err(e.into()),
    }
}

/// Aborts a staged row recovery cannot commit.
async fn drop_row(s: &Services, row: &ApplyRecord, reason: &str) -> Result<(), ApiError> {
    Ok(s.deps
        .bundles
        .abort_apply(row.id, reason, s.clock.now())
        .await?)
}
