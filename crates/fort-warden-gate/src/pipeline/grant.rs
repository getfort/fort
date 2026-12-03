//! Step 7: grants and approvals for a request whose combined verdict is ask (design/02 §4.2
//! step 7, §4.4, §4.5; ENF-007, ENF-008, ENF-012, ENF-017, ENF-018, ENF-023, R72, R83). A grant
//! only turns an ask into an allow, never a deny, and a batch uses all its grants or none. Every
//! error denies (ENF-011).

use std::sync::Arc;

use fort_core::approval::{ApprovalOrigin, GrantKey, GrantScope};
use fort_core::gate::EgressRequest;
use fort_core::policy_ir::{AskOptions, StepUpRequirement};
use fort_core::reason::{ReasonCode, codes as core_codes};
use fort_core::{DecisionId, TimestampMs};
use fort_warden_approvals::{ConsumeOutcome, GrantRef, OpenApproval, OpenOutcome};

use super::decide::{self, ItemVerdict, Verdict};
use super::inspect::{Inspected, Item};
use super::{Deadline, FINISH_MARGIN};
use crate::codes;
use crate::record::{Consume, Draft};
use crate::state::{Gate, Resolved};

/// What step 7 decides over.
pub(super) struct Asked<'a> {
    pub(super) r: &'a EgressRequest,
    pub(super) resolved: &'a Resolved,
    pub(super) inspected: &'a Inspected<'a>,
    pub(super) verdicts: &'a [ItemVerdict],
}

/// One ask item: its index, call and options.
struct Ask<'a> {
    index: usize,
    item: &'a Item,
    verdict: &'a ItemVerdict,
    key: GrantKey,
}

impl Ask<'_> {
    fn options(&self) -> Result<&AskOptions, ReasonCode> {
        self.verdict.ask.as_ref().ok_or(core_codes::FAIL_INTERNAL)
    }
}

/// A grant the current ask may use: a `once` grant, or a `run` grant while the ask still allows
/// run grants (R72); never a grant of an `any` approval once the ask requires OIDC (R83), nor
/// one whose approval needed fewer approvers than the ask now does (ENF-023, design/03 §3.15).
/// This covers those cases between a bundle swap and its rebase; a once grant of a
/// `widen_allowed` approval under an ask that now allows no run grant is left to the rebase.
pub(super) fn usable(o: &AskOptions, g: &GrantRef) -> bool {
    let scope_ok = g.scope == GrantScope::Once || o.allow_run_grant;
    let oidc_ok = !(o.step_up == StepUpRequirement::Oidc && g.step_up == StepUpRequirement::Any);
    scope_ok && oidc_ok && g.required_approvals >= o.required_approvals
}

/// Settles an ask: a declined identical call denies for its cooldown (ENF-018); a stale snapshot
/// denies `arc_fail_store` (design/03 §3.10.1); usable grants for every ask are consumed
/// together (ENF-017) and allow; otherwise every ask without a grant opens or reuses an approval
/// and the request answers the first one (ENF-008, ENF-012).
pub(super) async fn settle(
    gate: &Gate,
    a: &Asked<'_>,
    draft: &mut Draft,
    deadline: &Deadline<'_>,
) -> Result<Verdict, ReasonCode> {
    let deps = gate.deps();
    let now = deps.clock.now();
    let asks = asks(a)?;
    for ask in &asks {
        if let Some(id) = deps.book.declined(&ask.key, now) {
            return Err(codes::declined(id));
        }
    }
    if !a.resolved.snapshot.is_current(&gate.state) {
        return Err(core_codes::FAIL_STORE);
    }
    // Identical calls share a key: each takes a use the earlier ones have not (ENF-012).
    let mut grants: Vec<Option<GrantRef>> = Vec::with_capacity(asks.len());
    for ask in &asks {
        let o = ask.options()?;
        let taken: Vec<_> = grants
            .iter()
            .flatten()
            .filter(|g| g.key == ask.key)
            .map(|g| g.id)
            .collect();
        let found = deps
            .book
            .lookup_grant_excluding(&ask.key, now, &taken, |g| usable(o, g));
        grants.push(found);
    }
    if grants.iter().all(Option::is_some) {
        #[cfg(test)]
        hold_before_consume(gate).await;
        let found: Vec<GrantRef> = grants.iter().flatten().copied().collect();
        let ids = asks.iter().map(|k| k.index).zip(found.iter().map(|g| g.id));
        let consume = Consume {
            task: spawn_consume(gate, found.clone(), draft.did, now),
            items: ids.collect(),
        };
        if consume_all(gate, a, consume, draft, deadline).await? {
            return Ok(Verdict::Allow);
        }
        // Lost the race: another call used a grant between our lookup and our consume. All or
        // none, so this call uses none and asks again (design/02 §4.5).
        grants.fill(None);
    }
    for (ask, grant) in asks.iter().zip(&grants) {
        if grant.is_none() {
            open(gate, a, ask, draft, deadline).await?;
        }
    }
    Ok(Verdict::Ask)
}

/// The ask items, in item order, with their grant keys. An ask on anything but a `tools/call`
/// is an invariant failure.
fn asks<'a>(a: &'a Asked<'a>) -> Result<Vec<Ask<'a>>, ReasonCode> {
    let b = &a.resolved.binding;
    let pairs = a.inspected.items.iter().zip(a.verdicts).enumerate();
    let mut out = Vec::new();
    for (index, (item, verdict)) in pairs {
        if verdict.verdict != Verdict::Ask {
            continue;
        }
        let Item::Call { grant_hash, .. } = item else {
            return Err(core_codes::FAIL_INTERNAL);
        };
        let key = GrantKey {
            agent_id: b.agent_id,
            generation: b.generation,
            grant_hash: *grant_hash,
        };
        out.push(Ask {
            index,
            item,
            verdict,
            key,
        });
    }
    Ok(out)
}

fn spawn_consume(
    gate: &Gate,
    grants: Vec<GrantRef>,
    did: DecisionId,
    now: TimestampMs,
) -> tokio::task::JoinHandle<Result<ConsumeOutcome, fort_warden_approvals::BookError>> {
    let book = Arc::clone(&gate.deps().book);
    tokio::spawn(async move { book.consume_all(&grants, did, now).await })
}

/// Waits for the consume within `gate.store_timeout` and the deadline: `true` when every grant
/// was used, `false` when it lost a race (nothing used). The task stays in the draft while it
/// runs, so a consume that commits after this call is cut is still recorded (design/02 §6.3).
async fn consume_all(
    gate: &Gate,
    a: &Asked<'_>,
    consume: Consume,
    draft: &mut Draft,
    deadline: &Deadline<'_>,
) -> Result<bool, ReasonCode> {
    let wait = gate.deps().config.store_timeout.min(deadline.remaining());
    let items = consume.items.clone();
    let consume = draft.consume.insert(consume);
    let joined = tokio::time::timeout(wait, &mut consume.task).await;
    let Ok(joined) = joined else {
        return Err(core_codes::FAIL_STORE);
    };
    draft.consume = None;
    match joined {
        Ok(Ok(ConsumeOutcome::Consumed(_))) => {
            draft.grants(&items);
            Ok(true)
        }
        Ok(Ok(ConsumeOutcome::LostRace)) => Ok(false),
        // The uses are spent but a stop or a rebase revoked a grant meanwhile: record them, and
        // deny with the stop's code if a stop did it (STP-001), else `arc_fail_store` so the
        // retry is decided under the new bundle.
        Ok(Ok(ConsumeOutcome::Revoked(_))) => {
            draft.grants(&items);
            let agent = a.resolved.binding.agent_id;
            Err(decide::stop(gate.deps(), agent)
                .err()
                .unwrap_or(core_codes::FAIL_STORE))
        }
        Ok(Err(_)) | Err(_) => Err(core_codes::FAIL_STORE),
    }
}

/// Opens or reuses the approval of one ask (design/03 §3.2). Two waits, bounded apart: the
/// agent's open lock and the store request. The whole call is cut at the decision deadline less
/// the finish margin (`arc_fail_timeout`: the store is not at fault when a queue ahead of this ask
/// was slow); the store request alone gets `gate.store_timeout` once the lock is held
/// (`arc_fail_store`).
async fn open(
    gate: &Gate,
    a: &Asked<'_>,
    ask: &Ask<'_>,
    draft: &mut Draft,
    deadline: &Deadline<'_>,
) -> Result<(), ReasonCode> {
    let deps = gate.deps();
    let req = approval(a, ask, draft.did)?;
    let whole = deadline.remaining().saturating_sub(FINISH_MARGIN);
    // No time left: nothing is sent to the book (a zero timeout still polls the call once, and
    // an approval would be committed for a call that is denied).
    if whole.is_zero() {
        return Err(core_codes::FAIL_TIMEOUT);
    }
    let opened = tokio::time::timeout(
        whole,
        deps.book
            .open_or_reuse_within(req, deps.clock.now(), deps.config.store_timeout),
    )
    .await;
    match opened {
        Ok(Ok(OpenOutcome::Opened(id) | OpenOutcome::Reused(id))) => {
            draft.approval(ask.index, id);
            Ok(())
        }
        Ok(Ok(OpenOutcome::CapReached)) => Err(core_codes::DENY_APPROVAL_CAP),
        Ok(Ok(OpenOutcome::RateLimited)) => Err(core_codes::DENY_APPROVAL_RATE),
        Ok(Ok(OpenOutcome::AgentStopped(c))) => Err(c.reason_code()),
        Ok(Err(_)) => Err(core_codes::FAIL_STORE),
        Err(_) => Err(core_codes::FAIL_TIMEOUT),
    }
}

/// The approval an ask opens: the snapshot's bundle, engine and apply, the call, the rule's
/// options (the strictest for a raised ask) and the deciding request.
fn approval(a: &Asked<'_>, ask: &Ask<'_>, did: DecisionId) -> Result<OpenApproval, ReasonCode> {
    let Item::Call {
        canonical,
        tool,
        grant_hash,
        call_hash,
        ..
    } = ask.item
    else {
        return Err(core_codes::FAIL_INTERNAL);
    };
    let o = ask.options()?;
    let bundle = a.resolved.snapshot.bundle();
    Ok(OpenApproval {
        project_id: a.resolved.agent.project_id,
        agent_id: a.resolved.binding.agent_id,
        generation: a.resolved.binding.generation,
        bundle_hash: bundle.hash,
        opening_apply: a.resolved.snapshot.opening_apply(),
        server: a.inspected.server_ref.clone(),
        tool: tool.clone(),
        canonical_call: canonical.clone(),
        grant_hash: *grant_hash,
        rule_ids: ask.verdict.rule_ids.clone(),
        // A raised ask's zero expiry takes the book's default.
        ttl: (!o.expiry.is_zero()).then_some(o.expiry),
        widen_allowed: o.allow_run_grant,
        step_up: o.step_up,
        required_approvals: o.required_approvals,
        origin: ApprovalOrigin {
            sandbox_id: a.r.sandbox_id.clone(),
            decision_id: did,
            request_id: a.r.request_id.clone(),
        },
        engine_id: bundle.engine_id.clone(),
        call_hash: *call_hash,
    })
}

/// Tests only: waits at the barrier a test set, between the lookup and the consume.
#[cfg(test)]
async fn hold_before_consume(gate: &Gate) {
    let barrier = gate
        .state
        .before_consume
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(b) = barrier {
        b.wait().await;
    }
}
