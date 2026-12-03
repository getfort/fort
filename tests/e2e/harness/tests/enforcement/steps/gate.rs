//! The gate through a real supervisor (design/02 §13.3 E2E): allow, a Warden deny, OpenShell's
//! prefilter deny, an ask approved with a step-up, and the identical retry allowed.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::driver::{CallResult, Outcome};
use crate::ledger::{self, Entry, decisions, of_kind};
use crate::util::{Res, ensure, now_ms};

/// The rule's id as the ledger records it: `<project>/agents/<agent>#<rule>` (design/02 §14).
const PROTECTED_RULE: &str = "e2e/agents/drv#guarded-protected";

fn expect(r: &CallResult, outcome: Outcome, status: u16, reason: Option<&str>) -> Res<()> {
    let reason_ok = reason.is_none_or(|want| r.reason_code.as_deref() == Some(want));
    ensure(
        r.outcome == outcome && r.http_status == Some(status) && reason_ok,
        format!("{}: {r:?}", r.label),
    )
}

fn decided(all: &[Entry], sandbox: &str, tool: &str, verdict: &str) -> bool {
    decisions(all, true)
        .iter()
        .any(|i| i.sandbox == sandbox && i.tool == tool && i.verdict == verdict)
}

/// The five calls of `allow_deny_ask` judged from the driver's report; the approval id.
fn judge_report(ctx: &Ctx) -> Res<String> {
    let report = super::drive(ctx, "drv", &super::script(ctx, "allow_deny_ask")?, &[])?;
    expect(report.one("echo")?, Outcome::Allowed, 200, None)?;
    // `guarded` is in prefilter_tools, so OpenShell hands it to Warden.
    expect(report.one("guarded-ok")?, Outcome::Allowed, 200, None)?;
    // Warden deny: a predicate rule, so not in OpenShell's denied_tools.
    expect(
        report.one("guarded-protected")?,
        Outcome::Denied,
        403,
        Some("arc_deny_e2e_protected"),
    )?;
    // OpenShell's prefilter deny: undeclared, so not in prefilter_tools; Warden never sees it.
    let undeclared = report.one("undeclared")?;
    expect(undeclared, Outcome::Denied, 403, None)?;
    let warden = undeclared
        .reason_code
        .as_deref()
        .is_some_and(|c| c.starts_with("arc_"));
    ensure(!warden, "the prefilter deny carries a Warden code")?;
    let ask = report.one("danger")?;
    expect(ask, Outcome::Ask, 403, None)?;
    // The id exactly as the agent sees it, in lower case (design/04 §2.3): `fort approval approve`
    // takes it as it is (SPA-614).
    ask.approval_id
        .clone()
        .ok_or_else(|| "the ask has no approval id".to_owned())
}

fn names_approval(e: &Entry, approval: &str) -> bool {
    e.payload["approval_id"]
        .as_str()
        .is_some_and(|a| a.eq_ignore_ascii_case(approval))
}

/// The ledger and the tool server agree with the report.
fn judge_evidence(ctx: &Ctx, sandbox: &str, drv_id: &str, since: u64, approval: &str) -> Res<()> {
    let all = ledger::wait_for(
        ctx,
        "the gate's decisions",
        Duration::from_secs(30),
        |all| {
            let protected = decisions(all, true).iter().any(|i| {
                i.sandbox == sandbox
                    && i.reason == "arc_deny_e2e_protected"
                    && i.rule_ids.iter().any(|r| r == PROTECTED_RULE)
            });
            let l7 = ledger::ocsf(all)
                .iter()
                .any(|o| o.sandbox == sandbox && o.rule_type == "l7-mcp" && o.action == "Denied");
            decided(all, sandbox, "echo", "allow")
                && protected
                && l7
                && !of_kind(all, "tool_call_result").is_empty()
                && of_kind(all, "approval_opened")
                    .iter()
                    .any(|e| names_approval(e, approval))
        },
    )?;
    let undeclared = decisions(&all, true)
        .iter()
        .any(|i| i.tool == "undeclared_delete");
    ensure(!undeclared, "Warden decided the undeclared tool")?;
    let log = super::tool_log(since)?;
    ensure(
        super::calls(&log, drv_id, "guarded").len() == 1,
        "the tool server did not see exactly the one allowed guarded",
    )?;
    ensure(
        super::calls(&log, drv_id, "undeclared_delete").is_empty(),
        "the undeclared tool reached the tool server",
    )?;
    ensure(
        super::calls(&log, drv_id, "danger").is_empty(),
        "the asked call reached the tool server",
    )
}

/// `e2e_gate_allow_deny_ask`.
pub fn e2e_gate_allow_deny_ask(ctx: &mut Ctx) -> Res<()> {
    let since = now_ms();
    let (drv_id, sandbox) = (super::agent_id(ctx, "drv")?, super::sandbox_id(ctx, "drv")?);
    let approval = judge_report(ctx)?;
    judge_evidence(ctx, &sandbox, &drv_id, since, &approval)?;
    // The approver decides with a step-up through the fake IdP.
    let user = ctx.approver.clone();
    let argv: Vec<String> = [
        "sudo",
        "-u",
        &user,
        fort_e2e::install::INSTALLED_FORT,
        "approval",
        "approve",
        &approval,
    ]
    .map(str::to_owned)
    .to_vec();
    ctx.device_flow(&argv, &user)?;
    ledger::wait_for(ctx, "grant_created", Duration::from_secs(30), |all| {
        of_kind(all, "grant_created")
            .iter()
            .any(|e| names_approval(e, &approval))
    })?;
    let retry = super::drive(ctx, "drv", &super::script(ctx, "retry_danger")?, &[])?;
    expect(retry.one("danger-retry")?, Outcome::Allowed, 200, None)?;
    let forwarded = super::forwarded(since, &drv_id, "danger")?;
    ensure(forwarded == 1, "the retry was not forwarded once")
}
