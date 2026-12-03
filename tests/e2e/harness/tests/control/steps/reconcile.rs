//! The reconciler across fortd crashes and a rolled-back store: one sandbox per agent however
//! a create is cut (RTM-006), and a policy that no longer matches Fort's store is detected and
//! corrected (RTM-010, `M18c-6 1a`: the drift is made Fort-side).

use std::time::Duration;

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::grpc::Grpc;
use crate::ledger::{self, Entry, of_kind};
use crate::support::hold::{FortdHold, fortd_kill};
use crate::support::sql::{self, STATE_DB};
use crate::support::sre::{Extra, Variant, redeploy};
use crate::support::{self, export_since, in_stream, label, managed_sandboxes};
use crate::util::{Context as _, Res, ensure, now_ms, wait_until};

/// Trials of RTM-006: the kill runs `i × STEP_MS` ms after `fort apply` returns. The real runs
/// show the window that cuts a create is short: `deploy_requested` follows the desired state by
/// 45–120 ms and the gateway commits the sandbox 65–117 ms after that, so the kills are dense in
/// the first 170 ms (a 120 ms step skipped it, a kill at 0 ms comes before `deploy_requested`).
/// A run whose kills all missed it fails: no trial was a cut create.
const TRIALS: u64 = 12;
const STEP_MS: u64 = 15;

fn op_of(e: &Entry) -> &str {
    e.payload["op_id"].as_str().unwrap_or_default()
}

/// After one trial: exactly one sandbox for `crash-<i>`'s generation, linked (`deployed`), and at
/// most one commit of it. A kill after the gateway committed the create but before its
/// `post_commit` reached fortd leaves no `runtime_sandbox_committed` at all: the gateway never
/// replays one (doc 07 "Persist on arrival"), and the reconciler resolves the create by name
/// rather than from it (RTM-006). The live run showed exactly that, so zero is allowed, two is not.
fn one_sandbox(ctx: &Ctx, name: &str) -> Res<()> {
    let id = support::agent_id(ctx, name)?;
    let generation = ctx.agent_field(name, "generation")?;
    let mine: Vec<Value> = managed_sandboxes(ctx)?
        .into_iter()
        .filter(|s| label(s, "fort.io/agent") == id)
        .collect();
    let [one] = mine.as_slice() else {
        return Err(format!("{name} has {} sandboxes", mine.len()));
    };
    ensure(
        label(one, "fort.io/generation") == generation,
        format!("{name}: a sandbox of another generation"),
    )?;
    let sandbox_id = one["metadata"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let all = ledger::export(ctx)?;
    let commits = of_kind(&all, "runtime_sandbox_committed")
        .iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox_id.as_str())
        .count();
    ensure(
        commits <= 1,
        format!("{name}: {commits} runtime_sandbox_committed"),
    )?;
    let linked = in_stream(&all, &id, "deployed")
        .into_iter()
        .any(|e| e.payload["generation"].as_u64() == generation.parse().ok());
    ensure(
        linked,
        format!("{name}: no `deployed` for generation {generation}"),
    )
}

/// Whether trial `name`'s create was cut by the kill at `kill_ms`: its `deploy_requested` came
/// before it, and a `runtime_write_requested {create, resume}` for the same op after it.
fn cut_mid_create(ctx: &Ctx, name: &str, kill_ms: u64) -> Res<bool> {
    let id = support::agent_id(ctx, name)?;
    let all = ledger::export(ctx)?;
    let after = export_since(ctx, kill_ms)?;
    let started = !of_kind(&after, "daemon_start").is_empty();
    let before: Vec<&str> = in_stream(&all, &id, "deploy_requested")
        .into_iter()
        .map(op_of)
        .collect();
    let late: Vec<&str> = in_stream(&after, &id, "deploy_requested")
        .into_iter()
        .map(op_of)
        .collect();
    let resumed = in_stream(&after, &id, "runtime_write_requested")
        .into_iter()
        .any(|e| {
            e.payload["write"] == "create"
                && e.payload["cause"] == "resume"
                && before.contains(&op_of(e))
                && !late.contains(&op_of(e))
        });
    Ok(started && resumed)
}

/// `e2e_restart_daemon_mid_create`.
pub fn e2e_restart_daemon_mid_create(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-006
    let mut cut = 0;
    for i in 0..TRIALS {
        let name = format!("crash-{i}");
        ctx.extras.push(Extra {
            name: name.clone(),
            script: None,
        });
        redeploy(ctx, Variant::Base, false)?;
        std::thread::sleep(Duration::from_millis(i * STEP_MS));
        let kill_ms = now_ms();
        fortd_kill()?;
        ctx.wait_ready(std::slice::from_ref(&name), Duration::from_mins(2))?;
        one_sandbox(ctx, &name)?;
        cut += usize::from(cut_mid_create(ctx, &name, kill_ms)?);
    }
    ctx.wait_all_ready()?;
    // Positive: never passes vacuously.
    ensure(cut >= 1, format!("no trial of {TRIALS} was cut mid-create"))
}

/// `drv`'s sandbox row in `state.db`: (`policy_version`, `policy_hash`).
fn store_policy(sandbox: &str) -> Res<(u64, String)> {
    let rows = sql::query(
        STATE_DB,
        "SELECT policy_version, policy_hash FROM sandboxes WHERE sandbox_id = ?",
        &json!([sandbox]),
    )?;
    let row = rows.first().ctx("drv's sandbox row")?;
    Ok((
        row["policy_version"].as_u64().unwrap_or(0),
        row["policy_hash"].as_str().unwrap_or_default().to_owned(),
    ))
}

/// The gateway's latest `LOADED` revision of `sandbox` (version, hash, policy text).
fn loaded(ctx: &Ctx, sandbox: &str) -> Res<(u64, String, String)> {
    let st = Grpc::operator(&ctx.env.root).sandbox_read(
        "GetSandboxPolicyStatus",
        &ctx.workspace,
        sandbox,
    )?;
    let r = &st["revision"];
    ensure(
        r["status"].as_str().is_some_and(|s| s.ends_with("LOADED")),
        format!("revision {}", r["status"]),
    )?;
    Ok((
        r["version"].as_u64().unwrap_or(0),
        r["policyHash"].as_str().unwrap_or_default().to_owned(),
        r["policy"].to_string(),
    ))
}

/// The drift chain in `drv`'s stream, in order, after `since`: detected, the corrective
/// `policy_update_requested`, its commit, corrected.
fn drift_chain(all: &[Entry], id: &str, sandbox: &str, expected: &str, observed: &str) -> Res<()> {
    let seq = |kind: &str, pred: &dyn Fn(&Entry) -> bool| {
        in_stream(all, id, kind)
            .into_iter()
            .find(|e| pred(e))
            .map(|e| e.seq)
    };
    let detected = seq("drift_detected", &|e| {
        e.payload["sandbox_id"] == sandbox
            && e.payload["drift"] == "policy_changed"
            && e.payload["expected"] == expected
            && e.payload["observed"] == observed
    })
    .ctx("drift_detected {policy_changed}")?;
    // Since #191 a drift correction records `policy_update_requested {op_id, sandbox_id}`, not a
    // `runtime_write_requested`.
    let write = in_stream(all, id, "policy_update_requested")
        .into_iter()
        .find(|e| e.seq > detected && e.payload["sandbox_id"] == sandbox)
        .ctx("the corrective policy_update_requested {sandbox_id}")?;
    let op = op_of(write).to_owned();
    let commit = seq("runtime_policy_committed", &|e| {
        e.payload["rpc"] == "UpdateConfig" && op_of(e) == op
    })
    .ctx("runtime_policy_committed for the corrective op")?;
    let corrected = seq("drift_corrected", &|e| {
        e.payload["action"] == "update_policy" && op_of(e) == op
    })
    .ctx("drift_corrected {update_policy}")?;
    ensure(
        detected < write.seq && write.seq < commit && commit < corrected,
        "the drift chain is out of order",
    )?;
    // A `policy_unattributed` detection may appear too; it must come before its correction.
    let unattributed = seq("drift_detected", &|e| {
        e.payload["drift"] == "policy_unattributed"
    });
    ensure(
        unattributed.is_none_or(|u| u < corrected),
        "policy_unattributed after its correction",
    )
}

/// `e2e_out_of_band_policy_corrected`.
pub fn e2e_out_of_band_policy_corrected(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-010
    let dir = "/var/lib/fort/e2e-drift";
    let (id, sbx_name) = (support::agent_id(ctx, "drv")?, ctx.sandbox("drv")?);
    let sandbox = ctx.agent_field("drv", "sandbox_id")?;
    let (r, hash_r) = store_policy(&sandbox)?;
    let hold = FortdHold::begin()?;
    support::copy_db(STATE_DB, dir)?;
    let pending = sql::scalar(
        &format!("{dir}/state.db"),
        "SELECT count(*) FROM ledger_outbox",
        &json!([]),
    )?;
    ensure(
        pending == "0",
        format!("the clean stop left {pending} outbox rows"),
    )?;
    hold.end()?;
    ctx.wait_all_ready()?;
    redeploy(ctx, Variant::DrvV2, true)?;
    let (r1, hash_r1) = wait_until(Duration::from_mins(1), "drv at revision r + 1", || {
        let (v, h) = store_policy(&sandbox)?;
        Ok((v > r && h != hash_r).then_some((v, h)))
    })?;
    ensure(
        loaded(ctx, &sbx_name)?.0 == r1,
        "the gateway is not at r + 1",
    )?;
    let hold = FortdHold::begin()?;
    support::restore_db(STATE_DB, dir)?;
    ensure(
        store_policy(&sandbox)? == (r, hash_r.clone()),
        "the restored state.db is not at revision r",
    )?;
    let restarted = now_ms();
    hold.end()?;
    ctx.notes
        .insert("drift_source".to_owned(), "fort_state_rollback".to_owned());
    // The ledger names a revision `<version>:<hash>`, for what Fort expected and what it found.
    let (expected, observed) = (format!("{r}:{hash_r}"), format!("{r1}:{hash_r1}"));
    let all = wait_until(Duration::from_secs(90), "the drift chain", || {
        let all = export_since(ctx, restarted)?;
        drift_chain(&all, &id, &sandbox, &expected, &observed).map(|()| Some(all))
    })?;
    drop(all);
    let (now_v, now_h) = store_policy(&sandbox)?;
    let (v, h, policy) = loaded(ctx, &sbx_name)?;
    ensure(
        (v, h) == (now_v, now_h),
        "the gateway's policy is not the one Fort holds",
    )?;
    ensure(
        !policy.contains("e2e-v2.invalid"),
        "the out-of-band endpoint is still in the policy",
    )?;
    ctx.wait_ready(&["drv".to_owned()], Duration::from_mins(2))
}
