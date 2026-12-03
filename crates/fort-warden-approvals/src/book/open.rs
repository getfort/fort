//! Opening an approval (design/03 §3.2, design/02 §4.4): checks under the agent's open lock,
//! then the store write and the index insert in their own task, so a caller cancelled by the
//! gate's `store_timeout` cannot leave a committed approval out of the index and its counts
//! (APR-007, APR-009, APR-014). The task answers the caller before it notifies. The caller's
//! wait is split in two: the agent's open lock (unbounded here) and the store request
//! ([`ApprovalBook::open_or_reuse_within`] bounds it).

use std::sync::Arc;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, ApprovalState};
use fort_core::ledger::payload::{ApprovalOpened, EntryBody};
use fort_core::ledger::{
    Actor, DecisionLayer, DecisionRecord, DecisionVerdict, Hash32, LedgerDraft, StreamRef,
};
use fort_core::notify::ApprovalEvent;
use fort_core::{AgentId, ApprovalId, EngineId, OrgId, ReasonCode, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::ApprovalRepo;
use fort_store::types::OpenRow;
use tokio::sync::oneshot;

use super::pending::{AgentSlot, PendingIndex, TotalSlot};
use super::{ApprovalBook, BookError, OpenApproval, OpenOutcome, new_ulid};
use crate::model::approval_expires_at;

impl ApprovalBook {
    /// Opens an approval or reuses the pending one for the same call (design/03 §3.2). Checks,
    /// in order, under the agent's open lock: a stop covering the agent, a pending approval for
    /// the same key (ENF-008), the per-agent cap (APR-007), the total cap (APR-009) and the open
    /// rate (APR-010); a capped or rate-limited ask opens nothing. A store error spends the rate
    /// token, so an agent cannot retry against a failing store faster than its rate. `Err`
    /// before a successful `rebuild` (the counts would start from zero), and when this open
    /// entered during a `rebase` or waited across one: the gate may have evaluated it under the
    /// bundle that rebase replaced, so it fails (the gate answers `arc_fail_store`) and the
    /// agent's retry is evaluated under the new one (APR-020).
    pub async fn open_or_reuse(
        &self,
        req: OpenApproval,
        now: TimestampMs,
    ) -> Result<OpenOutcome, BookError> {
        self.open(req, now, None).await
    }

    /// [`open_or_reuse`](Self::open_or_reuse) with a budget for the store request: the wait for
    /// the answer of the write (and the index update after it), from the moment the agent's open
    /// lock is held. The wait for that lock is not counted: it is the caller's to bound (the gate
    /// bounds it by its decision deadline). Past the budget the caller gets `Internal` and the
    /// write goes on in its own task, so a committed approval is still indexed.
    pub async fn open_or_reuse_within(
        &self,
        req: OpenApproval,
        now: TimestampMs,
        write: Duration,
    ) -> Result<OpenOutcome, BookError> {
        self.open(req, now, Some(write)).await
    }

    async fn open(
        &self,
        req: OpenApproval,
        now: TimestampMs,
        write: Option<Duration>,
    ) -> Result<OpenOutcome, BookError> {
        if !self.is_ready() {
            return Err(BookError::Internal);
        }
        let cfg = &self.deps.config;
        let epoch = self.policy_epoch();
        let slot = self.pending.slot(req.agent_id);
        let serial = Arc::clone(&slot.open).lock_owned().await;
        if let Some(out) = self.admit(req.agent_id, epoch)? {
            return Ok(out);
        }
        if let Some(out) = reuse_or_cap(&slot, &req, cfg) {
            return Ok(out);
        }
        let probe = self.probe_project() == Some(req.project_id);
        let (approval, engine_id, call_hash) = approval_from(req, now, cfg, probe);
        let draft = opened_draft(&approval, engine_id, call_hash)?;
        let Some(place) = self.pending.reserve(cfg.max_pending_total) else {
            return Ok(OpenOutcome::CapReached);
        };
        let rate = cfg.open_rate_per_agent_per_min;
        if !slot.state().bucket.try_take(now, rate) {
            return Ok(OpenOutcome::RateLimited);
        }
        let pending = Arc::clone(&self.pending);
        let repo = Arc::clone(&self.deps.approval_repo);
        let publisher = self.publisher.clone();
        let notify = !probe;
        let (answer, answered) = oneshot::channel();
        tokio::spawn(async move {
            // Held until the index reflects the write, even if the caller is gone.
            let serial = serial;
            let (out, opened) = match repo.open(&approval, &[draft]).await {
                Ok(OpenRow::Created) => {
                    let id = approval.id;
                    let approval = Arc::new(approval);
                    pending.insert(Arc::clone(&approval), Some(place));
                    (Ok(OpenOutcome::Opened(id)), Some(approval))
                }
                Ok(OpenRow::Existing(id)) => {
                    // Nothing was opened, so the open rate is not spent.
                    slot.state().bucket.refund(rate);
                    (repair(&*repo, &pending, id, place).await, None)
                }
                Err(e) => (Err(e), None),
            };
            drop(serial);
            // Answer first: the notifier is never on the gate's hot path (design/02 §4.4).
            let _ = answer.send(out);
            if let Some(a) = opened {
                publisher.publish(ApprovalEvent::Opened(a), notify);
            }
        });
        answer_within(answered, write).await
    }
}

impl ApprovalBook {
    /// The checks that need the agent's lock, so what happened while this open waited for it is
    /// seen: a stop that engaged (answered), a rebase it entered during or waited across (`Err`).
    fn admit(&self, agent: AgentId, epoch: Option<u64>) -> Result<Option<OpenOutcome>, BookError> {
        if let Some(code) = self.stop_code(agent) {
            return Ok(Some(OpenOutcome::AgentStopped(code)));
        }
        if epoch.is_none() || self.policy_epoch() != epoch {
            return Err(BookError::Internal);
        }
        Ok(None)
    }
}

/// The write task's answer, within `budget` when there is one. `Internal` when the budget ends
/// first (the task goes on) or the task died before answering.
async fn answer_within(
    answered: oneshot::Receiver<Result<OpenOutcome, StoreError>>,
    budget: Option<Duration>,
) -> Result<OpenOutcome, BookError> {
    let got = match budget {
        Some(budget) => tokio::time::timeout(budget, answered)
            .await
            .map_err(|_| BookError::Internal)?,
        None => answered.await,
    };
    got.map_err(|_| BookError::Internal)?
        .map_err(BookError::from)
}

/// The pending approval for the same call (ENF-008), or the per-agent cap (APR-007).
fn reuse_or_cap(
    slot: &AgentSlot,
    req: &OpenApproval,
    cfg: &ApprovalsConfig,
) -> Option<OpenOutcome> {
    let st = slot.state();
    if let Some(id) = st.by_key.get(&(req.generation, req.grant_hash)) {
        return Some(OpenOutcome::Reused(*id));
    }
    let per_agent = usize::try_from(cfg.max_pending_per_agent).unwrap_or(usize::MAX);
    (st.by_key.len() >= per_agent).then_some(OpenOutcome::CapReached)
}

/// `Existing`: the index missed a pending approval the store holds; index it and reuse it.
async fn repair(
    repo: &dyn ApprovalRepo,
    pending: &PendingIndex,
    id: ApprovalId,
    place: TotalSlot,
) -> Result<OpenOutcome, StoreError> {
    // An approval refused in memory whose store refusal is still being written stays out of
    // the index: the agent waits on it (`Reused`), and nobody can decide it.
    if pending.is_refusing(id) {
        return Ok(OpenOutcome::Reused(id));
    }
    let found = repo.get(id).await?;
    if let Some((a, _)) = found.filter(|(a, _)| a.state == ApprovalState::Pending) {
        pending.insert(Arc::new(a), Some(place));
    }
    Ok(OpenOutcome::Reused(id))
}

/// The approval `req` opens at `now`, with the engine and call hash its ledger entry records.
/// It needs the rule's quorum or the install-wide floor, whichever is larger (R114); a
/// `fort-probe` approval always needs one, which only `decide_probe` gives (R113).
fn approval_from(
    req: OpenApproval,
    now: TimestampMs,
    cfg: &ApprovalsConfig,
    probe: bool,
) -> (Approval, EngineId, Hash32) {
    let required_approvals = if probe {
        1
    } else {
        req.required_approvals.max(cfg.required_approvals)
    };
    let approval = Approval {
        id: ApprovalId::from_ulid(new_ulid(now)),
        org_id: OrgId::default(),
        project_id: req.project_id,
        agent_id: req.agent_id,
        generation: req.generation,
        bundle_hash: req.bundle_hash,
        opening_apply: req.opening_apply,
        grant_hash: req.grant_hash,
        server: req.server,
        tool: req.tool,
        canonical_call: req.canonical_call,
        rule_ids: req.rule_ids,
        required_approvals,
        widen_allowed: req.widen_allowed,
        step_up: req.step_up,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: now,
        expires_at: approval_expires_at(now, req.ttl, cfg),
        decided_at: None,
        origin: req.origin,
        slack: None,
        caller_chain: Vec::new(),
    };
    (approval, req.engine_id, req.call_hash)
}

/// `approval_opened` on the agent's stream: actor the agent, a `fort_gate` ask with
/// `arc_ask_<approval>` (design/04 §2.3, LED-006), written in the open's transaction (LED-017).
fn opened_draft(
    a: &Approval,
    engine_id: EngineId,
    call_hash: Hash32,
) -> Result<LedgerDraft, BookError> {
    let mut rule_ids: Vec<String> = a.rule_ids.iter().map(|r| r.as_str().to_owned()).collect();
    rule_ids.sort();
    rule_ids.dedup();
    let decision = DecisionRecord {
        layer: DecisionLayer::FortGate,
        verdict: DecisionVerdict::Ask,
        reason_code: Some(ReasonCode::ask(a.id)),
        rule_ids,
        bundle_hash: a.bundle_hash,
        engine_id,
        call_hash: Some(call_hash),
        grant_hash: Some(a.grant_hash),
        approval_ids: Vec::new(),
        grant_ids: Vec::new(),
        signals: Vec::new(),
    };
    let body = EntryBody::ApprovalOpened(ApprovalOpened {
        approval_id: a.id,
        generation: a.generation,
        tool: a.tool.clone(),
        server: a.server.clone(),
        expires_at: a.expires_at,
        required_approvals: a.required_approvals,
    });
    let actor = Actor::Agent {
        agent_id: a.agent_id,
        generation: a.generation,
        sandbox_id: a.origin.sandbox_id.clone(),
    };
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, a.requested_at, actor, Some(decision), body)
        .map_err(|_| BookError::Internal)
}

#[cfg(test)]
#[path = "open_within_tests.rs"]
mod within_tests;
