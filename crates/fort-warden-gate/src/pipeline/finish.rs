//! Steps 8–9 (design/02 §4.2 `finish`): the answer and its attestation (ENF-005), the decision
//! record (LED-005, LED-006), the handshake deny stamp (ENF-024) and the probe tap (design/16
//! §3.2 step 5). A record that cannot be built denies (ENF-011).

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use fort_core::gate::{EgressRequest, EntryKind, GateDecision, HttpMethod, ProbeTap};
use fort_core::ledger::{LedgerError, LedgerRecord, RecordSlot};
use fort_core::reason::{ReasonCode, codes};
use fort_core::{AgentId, DecisionId, Generation, SandboxId};
use fort_warden_approvals::ConsumeOutcome;
use serde_json::Value;

use super::decide::Verdict;
use super::inspect;
use crate::attest::Stamp;
use crate::record::{self, Draft};
use crate::route::{self, Route};
use crate::state::Gate;

/// Denials that keep their error status even on a handshake request (design/02 §4.2 `finish`,
/// §8.4 item 6): the target is not the relay, the entry is not MCP, a query string, and the
/// shell's own timing and load refusals.
const NOT_CONVERTED: [ReasonCode; 6] = [
    codes::DENY_TARGET_UNKNOWN,
    codes::DENY_ENTRY_CONFIG,
    codes::DENY_MCP_QUERY,
    codes::FAIL_TIMEOUT,
    codes::FAIL_OVERLOADED,
    codes::FAIL_DRAINING,
];

/// Ends one decision: stamps an allow, records the decision in the reserved slot, turns a
/// handshake denial into a deny stamp and hands an allowed probe `report` to the tap. Returns
/// the answer, and the code a deny stamp carries in place of a plain deny.
pub(super) fn finish(
    gate: &Gate,
    r: &EgressRequest,
    slot: RecordSlot,
    draft: Draft,
    verdict: Verdict,
    latency: Duration,
) -> (GateDecision, Option<ReasonCode>) {
    let deps = gate.deps();
    let stamp = Stamp {
        keys: &deps.attest,
        now: deps.clock.now(),
        did: draft.did,
        r,
    };
    let decision = answer(&stamp, &draft, verdict);
    let report = probe_report(&draft);
    let who = draft.who;
    let decision = match record(gate, slot, draft, &decision, latency) {
        Ok(()) => decision,
        Err(code) => {
            gate.admission
                .count(&r.sandbox_id, &code, deps.clock.monotonic());
            GateDecision::deny(code)
        }
    };
    conclude(gate, r, (stamp.did, who), decision, report)
}

/// What an allowed probe `tools/call report` hands the tap: the tap, the agent and the arguments.
pub(super) type ProbeReport = (Arc<dyn ProbeTap>, AgentId, Value);

/// The end of a decision once it is recorded (and, with a durable wait, made durable): a deny
/// becomes a handshake deny stamp where ENF-024 says so, and an allowed probe `report` goes to
/// the tap. Returns the answer, and the code a deny stamp carries in place of a plain deny.
pub(super) fn conclude(
    gate: &Gate,
    r: &EgressRequest,
    (did, who): (DecisionId, Option<(AgentId, Generation)>),
    decision: GateDecision,
    report: Option<ProbeReport>,
) -> (GateDecision, Option<ReasonCode>) {
    if let GateDecision::Deny { code } = decision {
        let code = ReasonCode::from(code);
        let answer = handshake_answer(gate, r, did, code.clone(), who);
        let replaced = matches!(answer, GateDecision::Allow { .. }).then_some(code);
        return (answer, replaced);
    }
    if let (GateDecision::Allow { .. }, Some((tap, agent, arguments))) = (&decision, report) {
        tap.deliver(agent, arguments);
    }
    (decision, None)
}

/// The decision for `verdict`: an allow carries a stamp for the resolved agent (ENF-005), an
/// ask names the first approval opened (ENF-012). Anything missing denies `arc_fail_internal`.
pub(super) fn answer(stamp: &Stamp<'_>, draft: &Draft, verdict: Verdict) -> GateDecision {
    match verdict {
        Verdict::Allow => match draft.who.map(|(a, g)| stamp.allow(a, g)) {
            Some(Ok(s)) => GateDecision::Allow { stamp: Some(s) },
            _ => GateDecision::deny(codes::FAIL_INTERNAL),
        },
        Verdict::Ask => draft.first_approval().map_or_else(
            || GateDecision::deny(codes::FAIL_INTERNAL),
            GateDecision::ask,
        ),
        Verdict::Deny(code) => GateDecision::deny(code),
    }
}

/// The tap, agent and arguments of a probe agent's single `tools/call report`, delivered only
/// if the request is finally allowed (design/16 §3.2 step 5).
pub(super) fn probe_report(draft: &Draft) -> Option<ProbeReport> {
    let tap = Arc::clone(draft.snapshot.as_ref()?.tap()?);
    let (tool, canonical) = draft.single_call()?;
    if tool != "report" {
        return None;
    }
    let (agent, _) = draft.who?;
    let mut call: Value = serde_json::from_slice(canonical.as_bytes()).ok()?;
    let arguments = call.get_mut("arguments")?.take();
    Some((tap, agent, arguments))
}

/// Sends the record into the reserved slot. While a grant consume is still being written, a
/// task owns the slot and the draft and records the consume's actual outcome (design/02 §6.3);
/// the record without grants built here is its fallback. A record that cannot be built (refused
/// or a panicking builder) becomes the slim deny of `arc_fail_internal` (LED-005, LED-006), and
/// `Err` tells the caller to deny and count the refusal.
fn record(
    gate: &Gate,
    slot: RecordSlot,
    draft: Draft,
    decision: &GateDecision,
    latency: Duration,
) -> Result<(), ReasonCode> {
    let Some(full) = guarded("full", || record::build(&draft, decision, latency, gate)) else {
        let denied = GateDecision::deny(codes::FAIL_INTERNAL);
        let slim = guarded("slim", || record::slim(&draft, &denied, latency, gate));
        settle(gate, slot, draft, (denied, latency), slim, true);
        return Err(codes::FAIL_INTERNAL);
    };
    settle(
        gate,
        slot,
        draft,
        (decision.clone(), latency),
        Some(full),
        false,
    );
    Ok(())
}

/// Records `fallback` now, or, while a grant consume is still being written, hands the slot and
/// the draft to a task that records the consume's outcome. `counted`: the caller already counted
/// this decision's refused build.
pub(super) fn settle(
    gate: &Gate,
    slot: RecordSlot,
    draft: Draft,
    (decision, latency): (GateDecision, Duration),
    fallback: Option<LedgerRecord>,
    counted: bool,
) {
    if draft.consume.is_none() {
        put(slot, fallback);
        return;
    }
    let late = Late {
        gate: gate.clone(),
        slot,
        sandbox: draft.sandbox_id.clone(),
        draft,
        decision,
        latency,
        fallback,
        counted,
    };
    gate.state.late.spawn(late.run());
}

/// Runs a record build with a panic caught: a refusal or a panic is logged (no data) and `None`.
pub(super) fn guarded(
    what: &'static str,
    build: impl FnOnce() -> Result<LedgerRecord, LedgerError>,
) -> Option<LedgerRecord> {
    let rec = std::panic::catch_unwind(AssertUnwindSafe(build))
        .ok()
        .and_then(Result::ok);
    if rec.is_none() {
        tracing::error!(build = what, "decision record refused");
    }
    rec
}

/// Puts `rec` in the reserved slot. With none, the slot is dropped: logged, never silent.
pub(super) fn put(slot: RecordSlot, rec: Option<LedgerRecord>) {
    if let Some(rec) = rec {
        drop(slot.record(rec));
    } else {
        tracing::error!("decision record lost: nothing could be built");
    }
}

/// The record of a decision whose grant consume outlived it.
struct Late {
    gate: Gate,
    slot: RecordSlot,
    sandbox: SandboxId,
    draft: Draft,
    decision: GateDecision,
    latency: Duration,
    /// The record built before the consume finished: the full one, or the slim one when the
    /// full build was refused (`None` if even that was).
    fallback: Option<LedgerRecord>,
    /// The refusal of this decision's record is already counted.
    counted: bool,
}

impl Late {
    /// Waits for the consume with no timeout of its own (the store bounds the write), then
    /// records it: committed uses with their grants and `grant_consumed_without_allow`, a lost
    /// race or an error with none. Consumption writes no outbox entry, so this record is its
    /// only evidence. The full record is built again with the grants; if that is refused or
    /// panics (this task is outside the decision's unwind boundary) the slim record is, with the
    /// grants too, so the evidence survives.
    async fn run(mut self) {
        if let Some(consume) = self.draft.consume.take() {
            let outcome = consume.task.await;
            if let Ok(Ok(ConsumeOutcome::Consumed(_) | ConsumeOutcome::Revoked(_))) = outcome {
                self.draft.grants(&consume.items);
            }
        }
        let (gate, draft, decision, latency) =
            (&self.gate, &self.draft, &self.decision, self.latency);
        let full = guarded("full", || record::build(draft, decision, latency, gate));
        if full.is_none() && !self.counted {
            let now = self.gate.deps().clock.monotonic();
            self.gate
                .admission
                .count(&self.sandbox, &codes::FAIL_INTERNAL, now);
        }
        let rec = full
            .or_else(|| guarded("slim", || record::slim(draft, decision, latency, gate)))
            .or(self.fallback);
        put(self.slot, rec);
    }
}

/// ENF-024 (design/02 §4.2 `finish`, §8.4 item 6): a deny of a handshake-only POST to a relay
/// route becomes an allow carrying a deny stamp (`vd = deny`, `rc`, the request ids), which the
/// relay answers as a JSON-RPC error and never forwards. Anything else, or a stamp that cannot
/// be signed (over 2,048 bytes), stays the plain deny.
pub(super) fn handshake_answer(
    gate: &Gate,
    r: &EgressRequest,
    did: DecisionId,
    code: ReasonCode,
    who: Option<(AgentId, Generation)>,
) -> GateDecision {
    let deps = gate.deps();
    let cfg = &deps.config;
    let t = &r.target;
    let convertible = !NOT_CONVERTED.contains(&code)
        && route::check_target(cfg, t).is_ok()
        && t.method == HttpMethod::Post
        && matches!(route::route(&t.path), Route::Tool | Route::Agent)
        && r.entry.kind == EntryKind::Mcp;
    let Some(ids) = convertible
        .then(|| inspect::handshake_items(cfg, r))
        .flatten()
    else {
        return GateDecision::deny(code);
    };
    let stamp = Stamp {
        keys: &deps.attest,
        now: deps.clock.now(),
        did,
        r,
    };
    match stamp.deny(who, code.clone(), ids) {
        Ok(s) => GateDecision::Allow { stamp: Some(s) },
        Err(_) => GateDecision::deny(code),
    }
}
