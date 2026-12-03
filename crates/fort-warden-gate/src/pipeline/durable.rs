//! Step 9 with `ledger.gate_wait_durable` (design/04 §3.2): the decision answers only after its
//! record is durable. Everything else about the answer is `finish`'s: the same stamp, the same
//! record, the same handshake deny stamp and probe tap. What this adds is the wait, and the
//! denial of any decision whose record could not be made durable in time (ENF-011, ENF-015).

use std::time::Duration;

use fort_core::gate::{EgressRequest, GateDecision};
use fort_core::ledger::{LedgerError, RecordSlot};
use fort_core::reason::{ReasonCode, codes};
use fort_warden_approvals::ConsumeOutcome;

use super::decide::{Held, Verdict};
use super::finish;
use super::{Deadline, FINISH_MARGIN, decide};
use crate::attest::Stamp;
use crate::record::{self, Draft};
use crate::state::Gate;

/// One decision at its end: what `finish` takes, and the limiter reservation, which the final
/// answer (not the preliminary verdict) decides the fate of.
pub(super) struct Ending<'r> {
    pub(super) r: &'r EgressRequest,
    pub(super) slot: RecordSlot,
    pub(super) draft: Draft,
    pub(super) verdict: Verdict,
    pub(super) latency: Duration,
    pub(super) held: Option<Held>,
}

/// Ends one decision like [`finish::finish`], waiting at most `wait` (and never past the
/// deadline, less the finish margin) for its record to be durable. A record that is not durable
/// in time, a ledger that failed, or a stop engaged meanwhile ends in a deny, and a deny that
/// follows a queued record is followed by a linked denial entry of the same decision.
pub(super) async fn finish_durable(
    gate: &Gate,
    deadline: &Deadline<'_>,
    wait: Duration,
    e: Ending<'_>,
) -> (GateDecision, Option<ReasonCode>) {
    let Ending {
        r,
        slot,
        mut draft,
        verdict,
        latency,
        held,
    } = e;
    let deps = gate.deps();
    let who = draft.who;
    let stamp = Stamp {
        keys: &deps.attest,
        now: deps.clock.now(),
        did: draft.did,
        r,
    };
    let decision = finish::answer(&stamp, &draft, verdict);
    let report = finish::probe_report(&draft);
    let ids = (draft.did, who);
    if draft.consume.is_some() && !spend_consume(&mut draft, deadline).await {
        // Overdue: the answer is a timeout, and the detached task records what the consume did.
        let denied = GateDecision::deny(codes::FAIL_TIMEOUT);
        let slim = finish::guarded("slim", || record::slim(&draft, &denied, latency, gate));
        finish::settle(gate, slot, draft, (denied.clone(), latency), slim, false);
        release(held, &denied);
        return finish::conclude(gate, r, ids, denied, report);
    }
    let Some((rec, decision)) = build(gate, r, &draft, decision, latency) else {
        finish::put(slot, None);
        let denied = GateDecision::deny(codes::FAIL_INTERNAL);
        release(held, &denied);
        return finish::conclude(gate, r, ids, denied, report);
    };
    let ticket = slot.record(rec);
    let budget = deadline.remaining().saturating_sub(FINISH_MARGIN);
    let cut = budget < wait;
    let committed = ticket.durable(budget.min(wait)).await;
    let failure = match committed {
        Err(LedgerError::Timeout) if cut => Some(codes::FAIL_TIMEOUT),
        Err(e) => Some(e.reason_code()),
        // A commit this close to the deadline may reach the shell after it.
        Ok(_) if deadline.remaining() < FINISH_MARGIN => Some(codes::FAIL_TIMEOUT),
        Ok(_) => stopped(gate, r, &decision),
    };
    let decision = match failure {
        None => decision,
        Some(code) => {
            let denied = GateDecision::deny(code.clone());
            gate.admission
                .count(&r.sandbox_id, &code, deps.clock.monotonic());
            link_denial(gate, &draft, &denied, latency);
            denied
        }
    };
    release(held, &decision);
    finish::conclude(gate, r, ids, decision, report)
}

/// The record of `decision`: the full one, else the slim deny of `arc_fail_internal` (the
/// decision becomes that deny, LED-005, LED-006). `None` when neither can be built.
fn build(
    gate: &Gate,
    r: &EgressRequest,
    draft: &Draft,
    decision: GateDecision,
    latency: Duration,
) -> Option<(fort_core::ledger::LedgerRecord, GateDecision)> {
    if let Some(full) = finish::guarded("full", || record::build(draft, &decision, latency, gate)) {
        return Some((full, decision));
    }
    let deps = gate.deps();
    gate.admission
        .count(&r.sandbox_id, &codes::FAIL_INTERNAL, deps.clock.monotonic());
    let denied = GateDecision::deny(codes::FAIL_INTERNAL);
    let slim = finish::guarded("slim", || record::slim(draft, &denied, latency, gate))?;
    Some((slim, denied))
}

/// Awaits the grant consume still in the draft, within the finish budget, and puts the grants it
/// spent in the draft, so the record is made with them. `false` when it is not done in time: the
/// consume stays in the draft for the detached task.
async fn spend_consume(draft: &mut Draft, deadline: &Deadline<'_>) -> bool {
    let budget = deadline.remaining().saturating_sub(FINISH_MARGIN);
    let Some(consume) = draft.consume.as_mut() else {
        return true;
    };
    let Ok(outcome) = tokio::time::timeout(budget, &mut consume.task).await else {
        return false;
    };
    if let Some(consume) = draft.consume.take()
        && let Ok(Ok(ConsumeOutcome::Consumed(_) | ConsumeOutcome::Revoked(_))) = outcome
    {
        draft.grants(&consume.items);
    }
    true
}

/// A stop engaged while the record was being made durable wins over an allow or an ask
/// (STP-001, ENF-003): the stop API has returned, so no later answer may allow. A deny needs no
/// re-check.
fn stopped(gate: &Gate, r: &EgressRequest, decision: &GateDecision) -> Option<ReasonCode> {
    match decision {
        GateDecision::Deny { .. } => None,
        _ => decide::stop(gate.deps(), r.entry.agent_id).err(),
    }
}

/// The limiter reservation follows the final answer: an allow keeps it, anything else releases.
fn release(held: Option<Held>, decision: &GateDecision) {
    if let Some(held) = held {
        held.finish(matches!(decision, GateDecision::Allow { .. }));
    }
}

/// Queues the denial that follows an entry already queued for this decision: the same
/// `decision_id`, verdict deny, `denied`'s code. The ledger keeps its queue in order, so the first
/// entry, even if it commits late, is always followed by this one. A refusal is logged and never
/// changes the answer, which is the denial either way.
fn link_denial(gate: &Gate, draft: &Draft, denied: &GateDecision, latency: Duration) {
    let Some(rec) = finish::guarded("slim", || record::slim(draft, denied, latency, gate)) else {
        return;
    };
    if let Err(e) = gate.deps().ledger.try_record(rec) {
        tracing::error!(error = %e, "linked denial not recorded; the answer is still the denial");
    }
}
