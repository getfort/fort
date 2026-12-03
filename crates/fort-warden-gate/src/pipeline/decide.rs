//! Stop, signals, limiter and per-item policy verdicts (design/02 §4.2 steps 2, 4–6; ENF-003,
//! ENF-004, ENF-006, ENF-021, R33). Signals and the limiter can only raise a verdict to ask, or
//! end it in a deny; nothing here can allow what the policy did not.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{StopReason, StopTarget, StopVia};
use fort_core::limiter::{LimitOutcome, Limiter, Reservation};
use fort_core::policy_ir::{AgentKey, AskOptions, RuleId, StepUpRequirement};
use fort_core::reason::{ReasonCode, codes as core_codes};
use fort_core::signal::{DecisionContext, SignalId, SignalOutcome};
use fort_core::{ActorRef, AgentId};
use fort_warden_policy::{ToolCallContext, VerdictOutcome};

use super::inspect::{Inspected, Item};
use crate::codes;
use crate::methods;
use crate::state::{Gate, GateDeps, LoadedBundle};

/// An item's verdict, and the combined verdict of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Allowed.
    Allow,
    /// Needs a human approval.
    Ask,
    /// Refused with this code.
    Deny(ReasonCode),
}

/// The options of an ask no rule set (a signal or the limiter raised it): the strictest, OIDC
/// step-up and single-use grants only. Its zero `expiry` (no rule has one) gives the approval
/// `approvals.default_ttl`.
const STRICTEST: AskOptions = AskOptions {
    expiry: Duration::ZERO,
    allow_run_grant: false,
    summary: None,
    step_up: StepUpRequirement::Oidc,
    // One approver; the book raises it to the install's floor (design/03 §3.15).
    required_approvals: 1,
};

/// One item's verdict before grants, with what its record and its approval need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ItemVerdict {
    /// The verdict.
    pub(super) verdict: Verdict,
    /// The matching rules (engine order, sorted).
    pub(super) rule_ids: Vec<RuleId>,
    /// An ask's options: the rule's, or [`STRICTEST`] for a raised ask.
    pub(super) ask: Option<AskOptions>,
}

impl ItemVerdict {
    fn of(r: Result<(), ReasonCode>) -> Self {
        Self {
            verdict: r.map_or_else(Verdict::Deny, |()| Verdict::Allow),
            rule_ids: Vec::new(),
            ask: None,
        }
    }

    /// `Allow` becomes an `Ask` with [`STRICTEST`] under a raise; `Ask` and `Deny` stay (never
    /// weaker), an `Ask` with its rule's options.
    fn raised(self, raise: Raise) -> Self {
        match (&self.verdict, raise) {
            (Verdict::Allow, Raise::Ask) => Self {
                verdict: Verdict::Ask,
                ask: Some(STRICTEST),
                ..self
            },
            _ => self,
        }
    }
}

/// What signals and the limiter added: nothing, or at least ask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Raise {
    /// Nothing.
    #[default]
    None,
    /// Every allowed call becomes an ask.
    Ask,
}

/// Step 2 (ENF-003): a stopped agent is refused before any other evaluation. The request is then
/// inspected for its record only (`Gate::note_stopped`, SPA-645), which never changes the verdict.
pub(super) fn stop(deps: &GateDeps, agent: AgentId) -> Result<(), ReasonCode> {
    match deps.stops.is_stopped(agent) {
        Some(scope) => Err(codes::stop(scope)),
        None => Ok(()),
    }
}

/// Step 4 (ENF-004): each signal in config order, each within `gate.signal_budget`. `Ask`, an
/// `Error` or a timeout raise to ask; `Stop` engages a stop of the agent and denies
/// `arc_stop_signal_<id>`.
pub(super) async fn signals(gate: &Gate, ctx: &DecisionContext) -> Result<Raise, ReasonCode> {
    let deps = gate.deps();
    let mut raise = Raise::None;
    for s in &deps.signals {
        let assessed = tokio::time::timeout(deps.config.signal_budget, s.assess(ctx)).await;
        match assessed.unwrap_or(SignalOutcome::Error) {
            SignalOutcome::None => {}
            SignalOutcome::Ask { .. } | SignalOutcome::Error => raise = Raise::Ask,
            SignalOutcome::Stop { reason } => {
                return Err(signal_stop(gate, ctx.agent, &s.id(), reason.as_ref()).await);
            }
        }
    }
    Ok(raise)
}

/// Engages the stop a signal asked for (by `system`, via `signal`, its id in the reason, R54)
/// before the call is answered. The call is denied `arc_stop_signal_<id>` whether or not the
/// stop switch took it (fail closed); a refusal is logged and counted.
async fn signal_stop(
    gate: &Gate,
    agent: AgentId,
    sid: &SignalId,
    reason: Option<&StopReason>,
) -> ReasonCode {
    let text = match reason {
        Some(r) => format!("signal {sid}: {}", r.as_str()),
        None => format!("signal {sid}"),
    };
    let reason = StopReason::sanitized(&text);
    let target = StopTarget::Agent(agent);
    let by = ActorRef::system();
    let stopped = gate
        .deps()
        .stops
        .stop(target, &by, StopVia::Signal, reason.as_ref())
        .await;
    if let Err(e) = stopped {
        gate.admission.count_stop_failure();
        tracing::error!(signal = %sid, error = %e, "signal stop failed; the call is denied");
    }
    codes::stop_signal(sid)
}

/// A limiter reservation, released when dropped unless the decision allowed.
pub(super) struct Held {
    limiter: Arc<dyn Limiter>,
    reservation: Option<Reservation>,
}

impl Held {
    /// Ends the decision: an allow keeps the reservation; anything else releases it.
    pub(super) fn finish(mut self, allowed: bool) {
        if allowed {
            self.reservation = None;
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(r) = self.reservation.take() {
            self.limiter.release(r);
        }
    }
}

/// Step 5: `Within` reserves, `Ask` raises, `Deny` is `arc_deny_limit_<reason>`.
pub(super) fn limiter(
    deps: &GateDeps,
    ctx: &DecisionContext,
    raise: &mut Raise,
) -> Result<Held, ReasonCode> {
    let reservation = match deps.limiter.check_and_reserve(ctx) {
        LimitOutcome::Within(r) => Some(r),
        LimitOutcome::Ask { .. } => {
            *raise = Raise::Ask;
            None
        }
        LimitOutcome::Deny { reason } => return Err(codes::limit(&reason)),
    };
    Ok(Held {
        limiter: Arc::clone(&deps.limiter),
        reservation,
    })
}

/// Step 6, per item in request order (ENF-021, ENF-006): a `tools/call` by the engine with its
/// arguments always `Some` (R94), then raised; other methods by the server's method list;
/// transport operations by its transport rules.
pub(super) fn policy(
    deps: &GateDeps,
    bundle: &LoadedBundle,
    agent: &AgentKey,
    inspected: &Inspected<'_>,
    raise: Raise,
) -> Vec<ItemVerdict> {
    let server = inspected.server;
    let decide = |item: &Item| match item {
        Item::Call {
            tool, arguments, ..
        } => {
            let ctx = ToolCallContext {
                agent,
                server: &server.server,
                tool,
                arguments: Some(arguments),
                caller_chain: &[],
            };
            let (verdict, rule_ids, ask) =
                match deps.engine.decide_tool_call(&bundle.policy, &ctx).outcome {
                    VerdictOutcome::Allow { rules } => (Verdict::Allow, rules, None),
                    VerdictOutcome::Ask { rules, options, .. } => {
                        (Verdict::Ask, rules, Some(options))
                    }
                    VerdictOutcome::Deny { rules, reason } => {
                        (Verdict::Deny(codes::policy_deny(&reason)), rules, None)
                    }
                    VerdictOutcome::Error { failure } => (
                        Verdict::Deny(codes::engine_failure(failure)),
                        Vec::new(),
                        None,
                    ),
                };
            let item = ItemVerdict {
                verdict,
                rule_ids,
                ask,
            };
            item.raised(raise)
        }
        Item::Method { name, .. } => ItemVerdict::of(methods::method_verdict(server, name)),
        Item::Transport(op) => ItemVerdict::of(methods::transport_verdict(server, *op)),
    };
    inspected.items.iter().map(decide).collect()
}

/// The first deny in item order, else ask if any item asks, else allow (ENF-012, POL-008). No
/// item at all is an invariant failure.
pub(super) fn combine(verdicts: &[ItemVerdict]) -> Verdict {
    if verdicts.is_empty() {
        return Verdict::Deny(core_codes::FAIL_INTERNAL);
    }
    let mut all = verdicts.iter().map(|v| &v.verdict);
    if let Some(deny) = all.clone().find(|v| matches!(v, Verdict::Deny(_))) {
        return deny.clone();
    }
    if all.any(|v| *v == Verdict::Ask) {
        Verdict::Ask
    } else {
        Verdict::Allow
    }
}
