//! Fort's gateway interceptor: post-commit ledger entries, no supervisor policy sync, and the
//! refusals of a copied operator cert, the advisor, writes while fortd is down and a foreign
//! operator certificate.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::ctx::{Ctx, FortdDown};
use crate::driver::Outcome;

use super::fortd_down;
use crate::grpc::{Grpc, Status};
use crate::ledger::{self, Entry, of_kind};
use crate::settle::{Since, wait_settled};
use crate::util::{Res, ensure, now_ms, random_hex, wait_until};

/// `runtime_policy_committed` entries per sandbox id.
fn policy_commits(all: &[Entry]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in of_kind(all, "runtime_policy_committed") {
        let sbx = e.payload["sandbox_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        out.entry(sbx)
            .or_default()
            .push(e.payload["rpc"].as_str().unwrap_or_default().to_owned());
    }
    out
}

fn revision(ctx: &Ctx, sandbox: &str) -> Res<(u64, String)> {
    let st = Grpc::operator(&ctx.env.root).sandbox_read(
        "GetSandboxPolicyStatus",
        &ctx.workspace,
        sandbox,
    )?;
    let version = st
        .pointer("/revision/version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let status = st
        .pointer("/revision/status")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    Ok((version, status))
}

/// After the first apply: each base agent's `CreateSandbox` and both providers' registrations
/// are in the ledger. The agents' sandbox ids.
fn first_apply_committed(ctx: &Ctx, all: &[Entry]) -> Res<BTreeMap<&'static str, String>> {
    let mut ids = BTreeMap::new();
    for agent in crate::ctx::BASE_AGENTS {
        let id = super::sandbox_id(ctx, agent)?;
        let created = of_kind(all, "runtime_sandbox_committed")
            .iter()
            .any(|e| e.payload["rpc"] == "CreateSandbox" && e.payload["sandbox_id"] == id.as_str());
        ensure(
            created,
            format!("no runtime_sandbox_committed CreateSandbox for {agent}"),
        )?;
        ids.insert(agent, id);
    }
    for provider in ["claude", "gpt"] {
        let named = |e: &&Entry| {
            e.payload["provider_name"]
                .as_str()
                .is_some_and(|n| n.contains(provider))
        };
        let seen = of_kind(all, "runtime_provider_committed").iter().any(named);
        ensure(
            seen,
            format!("no runtime_provider_committed for {provider}"),
        )?;
    }
    Ok(ids)
}

/// `e2e_icp_post_commit_ledger`: Fort's own writes reach the ledger after commit; a network
/// change is applied in place (`UpdateConfig`) to `prov` only.
pub fn e2e_icp_post_commit_ledger(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-003
    let all = ledger::export(ctx)?;
    let ids = first_apply_committed(ctx, &all)?;
    let before = policy_commits(&all);
    let prov = ctx.agent("prov")?;
    let generation = crate::util::find(&prov, &["generation"]).cloned();
    crate::fixtures::apply(ctx, crate::fixtures::V2)?;
    let sandbox = ctx.sandbox("prov")?;
    wait_until(Duration::from_mins(1), "prov's revision 2 loaded", || {
        let (v, st) = revision(ctx, &sandbox)?;
        if v >= 2 && st.ends_with("LOADED") {
            Ok(Some(()))
        } else {
            Err(format!("revision {v} {st}"))
        }
    })?;
    let after = ledger::wait_for(
        ctx,
        "prov's UpdateConfig commit",
        Duration::from_secs(30),
        |all| {
            policy_commits(all)
                .get(&ids["prov"])
                .is_some_and(|r| r.iter().any(|r| r == "UpdateConfig"))
        },
    )?;
    ensure(
        super::sandbox_id(ctx, "prov")? == ids["prov"],
        "prov was recreated, not updated in place",
    )?;
    let now = crate::util::find(&ctx.agent("prov")?, &["generation"]).cloned();
    ensure(
        now == generation,
        format!("prov's generation moved: {generation:?} → {now:?}"),
    )?;
    let after = policy_commits(&after);
    for (agent, id) in ids.iter().filter(|(a, _)| **a != "prov") {
        let (b, a) = (
            before.get(id).map_or(0, Vec::len),
            after.get(id).map_or(0, Vec::len),
        );
        ensure(a == b, format!("{agent} gained a runtime_policy_committed"))?;
    }
    Ok(())
}

/// `e2e_icp_no_supervisor_sync`: no supervisor writes the policy back (L-F4 differs).
pub fn e2e_icp_no_supervisor_sync(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-012
    let all = ledger::export(ctx)?;
    let denied = ledger::validate_denied(&all, "UpdateConfig", "sandbox");
    ensure(
        denied.is_empty(),
        format!("sandbox UpdateConfig attempts: {denied:?}"),
    )?;
    let sandbox_sync = crate::obs::journal_count("openshell-gateway", ctx.since_s, |l| {
        l.contains("UpdateConfig")
            && ["principal=sandbox", "caller=sandbox"]
                .iter()
                .any(|m| l.contains(m))
    })?;
    ensure(
        sandbox_sync == 0,
        "a sandbox UpdateConfig in the gateway's journal",
    )?;
    // Positive: the sandbox runs and reads its filesystem.
    let p = super::probe(ctx, "prov", &["read", "/etc/os-release"])?;
    ensure(p.ok, format!("read /etc/os-release in prov: {:?}", p.errno))?;
    ctx.wait_ready(&["prov".to_owned()], Duration::from_secs(30))
}

fn denied_count(ctx: &Ctx, rpc: &str, reason: &str) -> Res<u64> {
    Ok(
        ledger::validate_denied(&ledger::export(ctx)?, rpc, "operator")
            .get(reason)
            .copied()
            .unwrap_or(0),
    )
}

fn wait_denied(ctx: &Ctx, rpc: &str, reason: &str, over: u64) -> Res<()> {
    let what = format!("runtime_validate_denied {rpc} {reason}");
    ledger::wait_for(ctx, &what, Duration::from_secs(30), |all| {
        ledger::validate_denied(all, rpc, "operator")
            .get(reason)
            .copied()
            .unwrap_or(0)
            > over
    })
    .map(drop)
}

fn refused(result: Result<Vec<Value>, Status>, what: &str) -> Res<Status> {
    match result {
        Err(s) => Ok(s),
        Ok(_) => Err(format!("{what} was accepted")),
    }
}

/// `e2e_icp_copied_operator_cert_denied`: fortd's own operator cert without a write intent.
pub fn e2e_icp_copied_operator_cert_denied(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-004
    let before = denied_count(ctx, "CreateSandbox", "no_write_intent")?;
    let name = format!("e2e-copied-{}", random_hex(4)?);
    let grpc = Grpc::operator(&ctx.env.root);
    let like = grpc.live_spec(&ctx.workspace, &ctx.sandbox("drv")?)?;
    refused(
        grpc.create_sandbox(&ctx.workspace, &name, &like)?,
        "CreateSandbox without an intent",
    )?;
    wait_denied(ctx, "CreateSandbox", "no_write_intent", before)?;
    match grpc.get_sandbox(&ctx.workspace, &name)? {
        Err(s) if s.code == "NotFound" => Ok(()),
        other => Err(format!("a sandbox {name} exists: {other:?}")),
    }
}

/// `e2e_icp_advisor_inert` (Q9): the supervisor's own proposals after a denial are refused,
/// none survives in the draft, and an operator cannot approve a draft chunk.
pub fn e2e_icp_advisor_inert(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-002
    let count = |all: &[Entry]| {
        ledger::validate_denied(all, "SubmitPolicyAnalysis", "sandbox")
            .get("policy_proposals_forbidden")
            .copied()
            .unwrap_or(0)
    };
    let before = count(&ledger::export(ctx)?);
    let p = super::probe(ctx, "prov", &super::UNDECLARED_OPENAI)?;
    ensure(
        p.status.is_none_or(|s| s == 403),
        format!("the undeclared host answered {:?}", p.status),
    )?;
    // A run with no proposal submitted proves nothing: the wait fails, it does not skip.
    ledger::wait_for(
        ctx,
        "a refused SubmitPolicyAnalysis with proposals",
        Duration::from_mins(2),
        |all| count(all) > before,
    )?;
    let grpc = Grpc::operator(&ctx.env.root);
    let sandbox = ctx.sandbox("prov")?;
    let draft = grpc.sandbox_read("GetDraftPolicy", &ctx.workspace, &sandbox)?;
    let chunks = draft["chunks"].as_array().map_or(0, Vec::len);
    ensure(chunks == 0, format!("{chunks} draft chunk(s) survived"))?;
    let body = serde_json::json!({"workspaceScope": {"workspace": ctx.workspace}, "sandbox": sandbox,
                                  "chunkId": "e2e-chunk"});
    let s = refused(grpc.call("ApproveDraftChunk", &body)?, "ApproveDraftChunk")?;
    ensure(
        s.code == "PermissionDenied",
        format!("ApproveDraftChunk refused with {s}"),
    )
}

/// A refusal while fortd is down: the interceptor failed closed, or the middleware's policy
/// validation could not reach fortd (L-A7). Anything else fails the step.
fn outage_refusal(s: &Status) -> bool {
    let closed = s.code == "PermissionDenied"
        && s.message
            .starts_with("gateway interceptor 'fort' failed closed");
    let validation =
        s.code == "InvalidArgument" && s.message.contains("policy middleware validation failed");
    closed || validation
}

/// The two raw writes of the outage test: a policy update of `prov` and a create copying
/// `drv`'s spec, both admissible up to the intent check (the specs are read before the outage),
/// so only fortd's absence, or the missing intent, refuses them.
struct RawWrites {
    grpc: Grpc,
    workspace: String,
    prov: String,
    prov_spec: Value,
    name: String,
    like: Value,
}

impl RawWrites {
    fn new(ctx: &Ctx, prov: &str, drv: &str) -> Res<Self> {
        let grpc = Grpc::operator(&ctx.env.root);
        Ok(Self {
            prov_spec: grpc.live_spec(&ctx.workspace, prov)?,
            like: grpc.live_spec(&ctx.workspace, drv)?,
            name: format!("e2e-down-{}", random_hex(4)?),
            grpc,
            workspace: ctx.workspace.clone(),
            prov: prov.to_owned(),
        })
    }

    /// Both sent; each must be refused, never accepted.
    fn refused(&self) -> Res<[(&'static str, Status); 2]> {
        let (ws, g) = (&self.workspace, &self.grpc);
        Ok([
            (
                "UpdateConfig",
                refused(
                    g.update_config(ws, &self.prov, &self.prov_spec)?,
                    "UpdateConfig",
                )?,
            ),
            (
                "CreateSandbox",
                refused(
                    g.create_sandbox(ws, &self.name, &self.like)?,
                    "CreateSandbox",
                )?,
            ),
        ])
    }
}

/// `e2e_icp_fortd_down_writes_fail_closed`: fortd crashed; writes refused for an enforcement
/// reason, and a governed call from a running sandbox never reaches the tool server. OpenShell
/// dials the relay (inside fortd) before it asks the middleware, so the call is closed with no
/// response and OCSF records the refused dial (SPA-661, coordinator decision #4 on #432). With a
/// stub holding the relay's port, OpenShell's own middleware-down path answers 403
/// `middleware_failed`. After fortd returns (no gateway restart) nothing changed.
pub fn e2e_icp_fortd_down_writes_fail_closed(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-006
    let (prov, drv) = (ctx.sandbox("prov")?, ctx.sandbox("drv")?);
    let (drv_id, drv_sandbox) = (super::agent_id(ctx, "drv")?, super::sandbox_id(ctx, "drv")?);
    let (rev, _) = revision(ctx, &prov)?;
    let before = (
        denied_count(ctx, "UpdateConfig", "no_write_intent")?,
        denied_count(ctx, "CreateSandbox", "no_write_intent")?,
    );
    let script = super::script(ctx, "governed_call")?;
    let marker = format!("fortd-down-{}", random_hex(4)?);
    let writes = RawWrites::new(ctx, &prov, &drv)?;
    let since = now_ms();
    let down = FortdDown::begin()?;
    for (what, s) in writes.refused()? {
        ensure(
            outage_refusal(&s),
            format!("{what} while fortd is down: {s}"),
        )?;
    }
    let called = now_ms();
    let report = super::drive_in(ctx, &drv, &script, &[("marker", &marker)])?;
    let r = report.one("governed")?.clone();
    ensure(
        fortd_down::closed_unanswered(&r),
        format!("the governed call while fortd is down was answered: {r:?}"),
    )?;
    middleware_down_path(ctx, &drv, &script)?;
    let reached = super::forwarded(since, &drv_id, "echo")?;
    ensure(
        reached == 0,
        format!("{reached} call(s) reached the tool server while fortd was down"),
    )?;
    down.end()?;
    // The supervisor's own record of the refused dial, sent once fortd takes OCSF again; or, when
    // OpenShell dropped the outage's records, its own report of the drop (decision #10 on #432).
    let window = (called, r.wall_ms, now_ms());
    let all = ledger::wait_for(
        ctx,
        "the supervisor's refused relay dial, or OpenShell's report that it dropped it",
        Duration::from_secs(30),
        |all| fortd_down::evidence(all, &drv_sandbox, window).is_some(),
    )?;
    let seen = fortd_down::evidence(&all, &drv_sandbox, window)
        .ok_or("the outage's evidence went missing")?;
    println!("== e2e_icp_fortd_down_writes_fail_closed: evidence {seen}");
    // L-F5: with no gateway restart, the same call is allowed again.
    wait_until(
        Duration::from_mins(1),
        "drv's governed call allowed again",
        || {
            let r = super::drive_in(ctx, &drv, &script, &[("marker", "back")])?;
            Ok((r.one("governed")?.outcome == Outcome::Allowed).then_some(()))
        },
    )?;
    // Positive control: the same raw bodies (fresh request ids) now reach the interceptor and
    // are evaluated.
    writes.refused()?;
    wait_denied(ctx, "UpdateConfig", "no_write_intent", before.0)?;
    wait_denied(ctx, "CreateSandbox", "no_write_intent", before.1)?;
    let (now, _) = revision(ctx, &prov)?;
    ensure(
        now == rev,
        format!("prov's revision moved from {rev} to {now}"),
    )
}

/// OpenShell's middleware-down path only (not what a fortd crash does): with a stub holding the
/// relay's port the tunnel comes up, the middleware call fails, and the call must get 403
/// `middleware_failed` with nothing sent on to the stub. The stub is stopped, freeing the port,
/// before fortd returns.
fn middleware_down_path(ctx: &Ctx, drv: &str, script: &crate::driver::Script) -> Res<()> {
    let stub = fortd_down::RelayStub::start(&format!("{}:7450", ctx.docker0))?;
    let report = super::drive_in(ctx, drv, script, &[("marker", "stub")]);
    let (accepted, received) = stub.stop();
    let r = report?.one("governed")?.clone();
    ensure(
        r.outcome == Outcome::Denied
            && r.http_status == Some(403)
            && r.reason_code.as_deref() == Some("middleware_failed"),
        format!("the governed call with the relay's port held and fortd down: {r:?}"),
    )?;
    ensure(
        accepted >= 1 && received == 0,
        format!("the relay stub accepted {accepted} and was sent {received} byte(s)"),
    )
}

/// `e2e_icp_foreign_operator_denied`: an operator cert from a second CA the gateway trusts is
/// refused by Fort (`operator_not_pinned`); the gateway's CA is restored after.
pub fn e2e_icp_foreign_operator_denied(ctx: &mut Ctx) -> Res<()> {
    // contract: ICP-001
    let before = denied_count(ctx, "CreateSandbox", "operator_not_pinned")?;
    let like = Grpc::operator(&ctx.env.root).live_spec(&ctx.workspace, &ctx.sandbox("drv")?)?;
    let (foreign, ca) = crate::certs::make_foreign(&ctx.artefact("foreign-ca")?)?;
    // Each restart waits for the last one to settle (SPA-686): a restart while the gateway
    // still starts a sandbox leaves that sandbox stuck for good in OpenShell v0.1.5. The
    // gateway here is the one `gateway_refuses_start_without_fortd`'s restart started.
    wait_settled(ctx, Since::Restart)?;
    crate::certs::trust_foreign(&ca)?;
    let result = (|| {
        wait_gateway(ctx)?;
        let grpc = Grpc::with(&ctx.env.root, foreign.cert.clone(), foreign.key.clone());
        let name = format!("e2e-foreign-{}", random_hex(4)?);
        // A transport error (the cert not accepted at TLS) is an Err here, never a pass.
        refused(
            grpc.create_sandbox(&ctx.workspace, &name, &like)?,
            "CreateSandbox, foreign operator",
        )?;
        wait_denied(ctx, "CreateSandbox", "operator_not_pinned", before)
    })();
    // Every agent back after the first restart, and the gateway settled, before the second.
    // Unsettled, the gateway is not restarted (that restart is the wedge): the file is
    // restored for its next start, and the step fails.
    if let Err(e) = wait_settled(ctx, Since::Restart) {
        crate::certs::restore_gateway_toml()?;
        return Err(e);
    }
    crate::certs::untrust_foreign()?;
    wait_gateway(ctx)?;
    result?;
    wait_settled(ctx, Since::Restart)
}

/// The gateway serving again after a restart: fortd's operator cert gets `GetGatewayInfo`.
pub fn wait_gateway(ctx: &Ctx) -> Res<()> {
    wait_until(Duration::from_mins(1), "the gateway serving", || {
        Grpc::operator(&ctx.env.root)
            .gateway_info()
            .map(|_| Some(()))
    })
}
