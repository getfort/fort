//! The consistency checks every entry, outbox draft and ledger record passes besides its schema
//! (design/04 §2.2, §2.3). They run on deserialisation and in the checked constructors, so the
//! writer never meets a record it would refuse and the verifier refuses an entry that breaks them.

use crate::approval::Decision;
use crate::ids::BundleHash;
use crate::ledger::{
    Actor, DecisionLayer, DecisionRecord, DecisionVerdict, LedgerError, StreamRef,
};
use crate::ledger_payload::{
    EntryBody, EntryKind, McpDecision, McpItem, StepUpRecordMethod, StopTargetText,
};
use crate::reason::{ReasonCode, codes};
use crate::time::TimestampMs;

const AGENT: u8 = 1;
const SYSTEM: u8 = 2;
const GATEWAY: u8 = 4;
const TOOLS: u8 = 8;

/// The largest JSON-RPC batch (ENF-012).
const MAX_BATCH: usize = 64;

/// Every check, in order; the first failure is returned (`LedgerError::Invalid`, so the caller
/// denies):
/// - the kind belongs on this stream (design/04 §2.3's tables);
/// - the actor fits the kind and the stream (an agent writes only to its own stream);
/// - a decision record exactly on the kinds that require one (LED-006), consistent with itself,
///   its payload and the gate items ([`check_decision`], [`check_items`]);
/// - counts and engines that would record nothing meaningful are refused ([`check_payload`]);
/// - a stop's scope matches its target and its stream;
/// - a `runtime_write_requested` carries `AgentCommon` exactly on an agent stream.
pub(crate) fn check_body(
    stream: &StreamRef,
    actor: &Actor,
    body: &EntryBody,
    decision: Option<&DecisionRecord>,
) -> Result<(), LedgerError> {
    let kind = body.kind();
    if allowed_streams(kind) & stream_class(stream) == 0 {
        return Err(LedgerError::Invalid("kind recorded on the wrong stream"));
    }
    check_actor(stream, actor, kind)?;
    if decision.is_some() != kind.requires_decision() {
        return Err(LedgerError::Invalid(
            "decision record present on the wrong kind",
        ));
    }
    if let (EntryBody::McpDecided(m), StreamRef::System) = (body, stream)
        && !(m.items.is_empty() && decision.is_some_and(|d| d.verdict == DecisionVerdict::Deny))
    {
        return Err(LedgerError::Invalid(
            "on system, mcp_decided records only an unbound sandbox's deny",
        ));
    }
    if let Some(d) = decision {
        check_decision(body, d)?;
        if let EntryBody::ToolCallDecided(m) | EntryBody::McpDecided(m) = body {
            check_items(kind, m, d)?;
        }
    }
    check_payload(body)?;
    check_stop(stream, body)?;
    check_agent_common(stream, body)
}

const fn stream_class(stream: &StreamRef) -> u8 {
    match stream {
        StreamRef::Agent(_) => AGENT,
        StreamRef::System => SYSTEM,
        StreamRef::Gateway => GATEWAY,
        StreamRef::Tools(_) => TOOLS,
    }
}

/// The streams a kind may be written to. Kinds not listed are `system`-only, so a kind added
/// later is as restricted as possible until it is placed here.
const fn allowed_streams(kind: EntryKind) -> u8 {
    use EntryKind as K;
    match kind {
        K::ToolCallDecided
        | K::ApprovalOpened
        | K::StepUpStarted
        | K::StepUpFailed
        | K::ApprovalDecided
        | K::ApprovalDecisionRecorded
        | K::ApprovalDecisionVoided
        | K::ApprovalExpired
        | K::ApprovalRefused
        | K::GrantCreated
        | K::GrantRevoked
        | K::GrantExpired
        | K::ToolCallResult
        | K::AgentDesired
        | K::DeployRequested
        | K::Deployed
        | K::DeployFailed
        | K::PolicyUpdateRequested
        | K::PolicyUpdated
        | K::PolicyUpdateFailed
        | K::RedeployRequested
        | K::AgentRemovalRequested
        | K::SandboxDeleted
        | K::AgentDeleted
        | K::AgentRestarted
        | K::AgentCrashLoop
        | K::SandboxLost
        | K::SandboxRestartAfterGateway
        | K::AgentCompleted
        | K::AgentStopRequested
        | K::AgentStopped
        | K::AgentStartRequested
        | K::StopViolationCorrected
        | K::RuntimeUngovernedStop
        | K::SandboxAdopted
        | K::DriftDetected
        | K::DriftCorrected => AGENT,
        K::McpDecided
        | K::GateOverload
        | K::StopApplied
        | K::StopReleased
        | K::RuntimeSandboxCommitted
        | K::RuntimeSandboxDeleteCommitted
        | K::RuntimePolicyCommitted
        | K::RuntimeWriteRequested => AGENT | SYSTEM,
        K::Ocsf | K::Loss => AGENT | GATEWAY,
        K::ToolServerDeployed
        | K::ToolServerRestarted
        | K::ToolServerUnhealthy
        | K::ToolServerFailed
        | K::ToolServerStopped => TOOLS,
        K::Purge => AGENT | SYSTEM | GATEWAY | TOOLS,
        _ => SYSTEM,
    }
}

/// Who may write a kind (design/04 §2.3's actor column).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writer {
    /// The agent of the stream.
    Agent,
    /// The OpenShell gateway or a supervisor.
    Runtime,
    /// fortd itself.
    System,
    /// `loss`: Runtime when OpenShell reported it, System when Fort's ingest did.
    RuntimeOrSystem,
    /// A human principal (`approval_decision_recorded`: the probe never decides below quorum).
    Principal,
    /// A principal or break-glass caller, or System where the kind's doc allows it (the probe's
    /// own decision, signal stops, bootstrap).
    PrincipalOrSystem,
}

/// The writer of each kind. Kinds not listed are System-only, so a kind added later is as
/// restricted as possible until it is placed here.
const fn writer(kind: EntryKind, on_system: bool) -> Writer {
    use EntryKind as K;
    match kind {
        K::McpDecided if on_system => Writer::Runtime,
        K::ToolCallDecided | K::ApprovalOpened | K::McpDecided => Writer::Agent,
        K::ToolCallResult
        | K::Ocsf
        | K::RuntimeSandboxCommitted
        | K::RuntimeSandboxDeleteCommitted
        | K::RuntimePolicyCommitted
        | K::RuntimeProviderCommitted
        | K::RuntimeProfilesCommitted
        | K::RuntimeUnattributedCommit
        | K::RelayRejected => Writer::Runtime,
        K::Loss => Writer::RuntimeOrSystem,
        K::ApprovalDecisionRecorded => Writer::Principal,
        K::StepUpStarted
        | K::StepUpFailed
        | K::ApprovalDecided
        | K::GrantCreated
        | K::StopApplied
        | K::StopReleased
        | K::ToolSecretSet
        | K::ToolSecretDeleted
        | K::BundleApplied
        | K::BundlePreapproved
        | K::LedgerExported
        | K::LedgerHeadsAccepted
        | K::ProbeRun
        | K::IdentityChanged
        | K::RoleChanged
        | K::BreakGlassSession
        | K::ProviderRegistered
        | K::ProviderRegistrationFailed
        | K::ProviderRotated
        | K::ProviderDeleted
        | K::ProjectCreated => Writer::PrincipalOrSystem,
        _ => Writer::System,
    }
}

/// An agent actor writes only to its own stream, and each kind gets the writer §2.3 gives it.
fn check_actor(stream: &StreamRef, actor: &Actor, kind: EntryKind) -> Result<(), LedgerError> {
    if let Actor::Agent { agent_id, .. } = actor
        && *stream != StreamRef::Agent(*agent_id)
    {
        return Err(LedgerError::Invalid("agent actor on another stream"));
    }
    let fits = match writer(kind, *stream == StreamRef::System) {
        Writer::Agent => matches!(actor, Actor::Agent { .. }),
        Writer::Runtime => matches!(actor, Actor::Runtime {}),
        Writer::System => matches!(actor, Actor::System {}),
        Writer::RuntimeOrSystem => matches!(actor, Actor::Runtime {} | Actor::System {}),
        Writer::Principal => matches!(actor, Actor::Principal { .. }),
        Writer::PrincipalOrSystem => matches!(
            actor,
            Actor::Principal { .. } | Actor::BreakGlass { .. } | Actor::System {}
        ),
    };
    if fits {
        Ok(())
    } else {
        Err(LedgerError::Invalid("actor does not fit the kind"))
    }
}

/// The decision record on its own and against its payload:
/// - a reason code absent exactly on `allow` (ENF-010); rule ids sorted ascending and unique;
/// - the layer and verdict fit the payload: gate entries are `fort_gate`; `approval_opened` is a
///   `fort_gate` ask with code `arc_ask_<approval>`; `approval_decided` is `fort_approvals`, an
///   allow with no code when it approves, else a deny with `arc_deny_declined_<approval>`;
/// - `BundleHash::NONE` exactly with engine `none`, and only on an `mcp_decided` deny taken before
///   a bundle was chosen (R58; design/02 §4.2 step 1 and §3.1): one of the pre-bundle codes, no
///   items, no rules.
fn check_decision(body: &EntryBody, d: &DecisionRecord) -> Result<(), LedgerError> {
    if d.reason_code.is_some() == (d.verdict == DecisionVerdict::Allow) {
        return Err(LedgerError::Invalid(
            "reason code must be absent exactly on allow",
        ));
    }
    if d.rule_ids.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(LedgerError::Invalid("rule ids must be sorted and unique"));
    }
    let fits_payload = match body {
        EntryBody::ToolCallDecided(_) | EntryBody::McpDecided(_) => {
            d.layer == DecisionLayer::FortGate
        }
        EntryBody::ApprovalOpened(a) => {
            d.layer == DecisionLayer::FortGate
                && d.verdict == DecisionVerdict::Ask
                && d.reason_code == Some(ReasonCode::ask(a.approval_id))
        }
        EntryBody::ApprovalDecided(a) => {
            let approved = a.decision == Decision::Approve;
            let code = (!approved).then(|| ReasonCode::declined(a.approval_id));
            d.layer == DecisionLayer::FortApprovals
                && d.verdict
                    == if approved {
                        DecisionVerdict::Allow
                    } else {
                        DecisionVerdict::Deny
                    }
                && d.reason_code == code
        }
        _ => true,
    };
    if !fits_payload {
        return Err(LedgerError::Invalid("decision does not fit its payload"));
    }
    check_no_bundle(body, d)
}

fn check_no_bundle(body: &EntryBody, d: &DecisionRecord) -> Result<(), LedgerError> {
    let no_bundle = d.bundle_hash == BundleHash::NONE;
    if no_bundle != d.engine_id.is_none() {
        return Err(LedgerError::Invalid(
            "a missing bundle and engine go together",
        ));
    }
    let pre_bundle = [
        codes::DENY_SANDBOX_UNKNOWN,
        codes::DENY_SANDBOX_MISMATCH,
        codes::DENY_ENTRY_CONFIG,
        codes::FAIL_POLICY_UNLOADED,
        codes::FAIL_INTERNAL,
        codes::FAIL_TIMEOUT,
        codes::FAIL_DRAINING,
    ];
    let unparsed = matches!(body, EntryBody::McpDecided(m) if m.items.is_empty());
    let allowed = unparsed
        && d.rule_ids.is_empty()
        && d.verdict == DecisionVerdict::Deny
        && d.reason_code
            .as_ref()
            .is_some_and(|c| pre_bundle.contains(c));
    if no_bundle && !allowed {
        return Err(LedgerError::Invalid(
            "no bundle is recorded only on a gate deny taken before one was chosen",
        ));
    }
    Ok(())
}

/// The gate items. `verdict` is each item's verdict before grants (design/04 §2.3); a consumed
/// grant (`grant_id`) turns an ask into an allow:
/// - an allowed item has no reason code and a denied one has one; an ask has one exactly when it
///   opened or reused an approval, and then it is `arc_ask_<approval>` (an ask refused for a cap,
///   a rate or a cooldown opened none);
/// - `approval_id` only on an ask without a grant; `grant_id` never on a deny (ENF-017);
/// - the decision lists exactly the items' approvals and grants, in item order (ENF-008);
/// - indices strictly increasing; a single request at most one item, a batch at most 64 (none
///   when the request was denied before it was parsed, which is never a `tool_call_decided`;
///   a stop denial keeps the items its request inspects into);
/// - `tool_call_decided` exactly when an item is a `tools/call` (design/04 §2.3);
/// - the decision at least as strict as its strictest item. A batch with an ask is recorded as
///   `ask`: ENF-012's "the batch is denied" is the answer on the wire, where an ask denies.
fn check_items(kind: EntryKind, m: &McpDecision, d: &DecisionRecord) -> Result<(), LedgerError> {
    let items = &m.items;
    if !items.iter().all(item_ok) {
        return Err(LedgerError::Invalid(
            "item verdict, code, approval or grant disagree",
        ));
    }
    let approvals: Vec<_> = items.iter().filter_map(|i| i.approval_id).collect();
    let grants: Vec<_> = items.iter().filter_map(|i| i.grant_id).collect();
    if approvals != d.approval_ids || grants != d.grant_ids {
        return Err(LedgerError::Invalid(
            "decision approvals or grants differ from its items",
        ));
    }
    if items
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.index >= b.index))
    {
        return Err(LedgerError::Invalid(
            "item indices must be unique and increasing",
        ));
    }
    let limit = if m.batch { MAX_BATCH } else { 1 };
    let has_call = items
        .iter()
        .any(|i| i.method.as_deref() == Some(crate::policy_ir::TOOLS_CALL));
    if items.len() > limit || has_call != (kind == EntryKind::ToolCallDecided) {
        return Err(LedgerError::Invalid("items do not fit the request"));
    }
    let strictest = items.iter().map(effective_strictness).max().unwrap_or(0);
    if strictness(d.verdict) < strictest {
        return Err(LedgerError::Invalid("decision is weaker than its items"));
    }
    Ok(())
}

fn item_ok(i: &McpItem) -> bool {
    let code_ok = match (i.verdict, i.approval_id) {
        (DecisionVerdict::Allow, _) | (DecisionVerdict::Ask, None) => i.reason_code.is_none(),
        (DecisionVerdict::Deny, _) => i.reason_code.is_some(),
        (DecisionVerdict::Ask, Some(a)) => i.reason_code == Some(ReasonCode::ask(a)),
    };
    let approval_ok =
        i.approval_id.is_none() || (i.verdict == DecisionVerdict::Ask && i.grant_id.is_none());
    let grant_ok = i.grant_id.is_none() || i.verdict != DecisionVerdict::Deny;
    code_ok && approval_ok && grant_ok
}

/// An item's verdict after grants: an ask that consumed a grant was allowed.
fn effective_strictness(i: &McpItem) -> u8 {
    if i.verdict == DecisionVerdict::Ask && i.grant_id.is_some() {
        0
    } else {
        strictness(i.verdict)
    }
}

/// Non-empty, and every count at least one.
fn counts_ok<'a>(mut counts: impl ExactSizeIterator<Item = &'a u32>) -> bool {
    counts.len() > 0 && counts.all(|n| *n > 0)
}

/// Payload values that would record nothing meaningful: an empty or zero count in a
/// `gate_overload` or `runtime_validate_denied` (written only when something was counted), and
/// engine `none` in `bundle_applied` (an applied bundle always has an engine), and an
/// `approval_decision_recorded` that is not a human approve.
fn check_payload(body: &EntryBody) -> Result<(), LedgerError> {
    let step_up = match body {
        EntryBody::ApprovalDecided(a) => Some(&a.step_up),
        EntryBody::ApprovalDecisionRecorded(a) => Some(&a.step_up),
        _ => None,
    };
    if let Some(s) = step_up {
        let local = s.method == StepUpRecordMethod::LocalPassword;
        if local != s.local_credential_epoch.is_some()
            || local != s.verified_at.is_some()
            || (local
                && (s.challenge_id.is_none()
                    || s.idp_iss.is_some()
                    || s.auth_time.is_some()
                    || s.slack_user_id.is_some()))
        {
            return Err(LedgerError::Invalid("inconsistent local step-up evidence"));
        }
    }
    let ok = match body {
        EntryBody::GateOverload(g) => counts_ok(g.counts_by_code.values()),
        EntryBody::RuntimeValidateDenied(r) => counts_ok(r.counts_by_reason.values()),
        EntryBody::BundleApplied(b) => !b.engine_id().is_none(),
        // An approve recorded below quorum, confirmed by a human (design/04 §2.3).
        EntryBody::ApprovalDecisionRecorded(a) => {
            a.decision == Decision::Approve && a.step_up.method != StepUpRecordMethod::Probe
        }
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(LedgerError::Invalid("payload records nothing"))
    }
}

const fn strictness(v: DecisionVerdict) -> u8 {
    match v {
        DecisionVerdict::Allow => 0,
        DecisionVerdict::Ask => 1,
        DecisionVerdict::Deny => 2,
    }
}

/// A stop's scope matches its target, and it is on its own stream: `agent:<target>` for one
/// agent, `system` for all (R57).
fn check_stop(stream: &StreamRef, body: &EntryBody) -> Result<(), LedgerError> {
    let stop = match body {
        EntryBody::StopApplied(s) => Some((s.is_consistent(), s.target)),
        EntryBody::StopReleased(s) => Some((s.is_consistent(), s.target)),
        _ => None,
    };
    let on_own_stream = |target| match target {
        StopTargetText::Agent(id) => *stream == StreamRef::Agent(id),
        StopTargetText::All => *stream == StreamRef::System,
    };
    match stop {
        Some((false, _)) => Err(LedgerError::Invalid("stop scope and target disagree")),
        Some((true, target)) if !on_own_stream(target) => {
            Err(LedgerError::Invalid("stop recorded on the wrong stream"))
        }
        _ => Ok(()),
    }
}

/// `runtime_write_requested` goes to an agent stream with all the `AgentCommon` fields, and to
/// `system` with none of them; anything else is refused (fail closed).
fn check_agent_common(stream: &StreamRef, body: &EntryBody) -> Result<(), LedgerError> {
    let EntryBody::RuntimeWriteRequested(r) = body else {
        return Ok(());
    };
    if r.agent_common() == Some(matches!(stream, StreamRef::Agent(_))) {
        Ok(())
    } else {
        Err(LedgerError::Invalid(
            "AgentCommon must be present exactly on an agent stream",
        ))
    }
}

/// A new record's body is at its kind's current payload version: an older shape (a tool secret's
/// version 1) is only ever read, from entries and outbox drafts written before the change.
pub(crate) fn check_current(body: &EntryBody) -> Result<(), LedgerError> {
    if body.payload_version() == body.kind().current_payload_version() {
        Ok(())
    } else {
        Err(LedgerError::Invalid("payload version is read only"))
    }
}

/// A trial encoding of everything a record seals: the timestamp's RFC 3339 form and the JCS of
/// the actor, the decision and the body. A value no type check catches (a timestamp past year
/// 9999 in `ts` or a payload field, an out-of-range `*_ms`) fails here, so a record the writer
/// could not seal is refused before the caller acts on it.
pub(crate) fn check_sealable(
    ts: TimestampMs,
    actor: &Actor,
    decision: Option<&DecisionRecord>,
    body: &EntryBody,
) -> Result<(), LedgerError> {
    let encodes = crate::ledger::ts::format(ts).is_ok()
        && serde_jcs::to_vec(actor).is_ok()
        && serde_jcs::to_vec(&decision).is_ok()
        && serde_jcs::to_vec(body).is_ok();
    if encodes {
        Ok(())
    } else {
        Err(LedgerError::Invalid("record cannot be encoded"))
    }
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "check_items_tests.rs"]
mod items_tests;
