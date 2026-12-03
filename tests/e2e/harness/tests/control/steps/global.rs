//! The gateway-global policy answers on the real OpenShell (RTM-010; M08e2b's decision on #191,
//! before M20a): `global_policy_active` reads `GetSandboxPolicyStatus {global: true}`, taking
//! `NOT_FOUND` as "no global policy", any OK answer with a revision as "yes" (whatever its status
//! or `active_version`, SPA-647) and anything else as an error.
//! The fakes in `fort-openshell` assume those answers; this step checks them against v0.1.5.

use serde_json::{Value, json};

use crate::ctx::Ctx;
use crate::grpc::{Grpc, Status};
use crate::steps::adopt::{ForeignWindow, UPDATE_CONFIG, agents_back};
use crate::util::{Res, ensure};

/// What a global `GetSandboxPolicyStatus` answered: a status, or the revision it reported.
enum Answer {
    Refused(Status),
    Revision {
        active_version: u64,
        status: String,
        revision: String,
    },
}

fn global_status(g: &Grpc, extra: &Value) -> Res<Answer> {
    let mut body = json!({"global": true});
    if let (Some(into), Some(from)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in from {
            into.insert(k.clone(), v.clone());
        }
    }
    match g.call("GetSandboxPolicyStatus", &body)? {
        Err(status) => Ok(Answer::Refused(status)),
        Ok(msgs) => {
            let m = msgs.first().cloned().unwrap_or_default();
            ensure(
                m.get("revision").is_some_and(Value::is_object),
                format!("an OK global answer without a revision: {m}"),
            )?;
            let revision: String = m["revision"].to_string().chars().take(600).collect();
            Ok(Answer::Revision {
                active_version: m["activeVersion"].as_u64().unwrap_or(0),
                status: m["revision"]["status"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                revision,
            })
        }
    }
}

/// No global policy: `NOT_FOUND`, exactly (any other code would be an error to the reconciler,
/// which is the safe side but not the assumption it makes).
fn absent(g: &Grpc, what: &str) -> Res<()> {
    match global_status(g, &json!({}))? {
        Answer::Refused(s) if s.code == "NotFound" => Ok(()),
        Answer::Refused(s) => Err(format!(
            "{what}: expected NotFound, got {}: {}",
            s.code, s.message
        )),
        Answer::Revision {
            active_version,
            revision,
            ..
        } => Err(format!(
            "{what}: expected NotFound, got a revision (active {active_version}): {revision}"
        )),
    }
}

/// Puts the global policy back to none, whatever state it is in. OpenShell v0.1.5 keeps a
/// deleted global revision as history: the delete answers `deleted: true` and the status then
/// answers the same revision as `SUPERSEDED`, never `NOT_FOUND` again (run 25, SPA-647). So the
/// policy is cleared when the status is `NOT_FOUND` or the revision it answers is `SUPERSEDED`.
fn clear(g: &Grpc) -> Res<()> {
    let body = json!({"global": true, "settingKey": "policy", "deleteSetting": true});
    // A gateway with no global policy may refuse the delete; the check that follows decides.
    let deleted = g.call("UpdateConfig", &body)?;
    match global_status(g, &json!({}))? {
        Answer::Refused(s) if s.code == "NotFound" => Ok(()),
        Answer::Revision {
            ref status,
            active_version: 0,
            ..
        } if status.ends_with("SUPERSEDED") => Ok(()),
        Answer::Refused(s) => Err(format!(
            "after clearing the global policy (the delete answered {deleted:?}): {}: {}",
            s.code, s.message
        )),
        Answer::Revision {
            active_version,
            revision,
            ..
        } => Err(format!(
            "after clearing the global policy (the delete answered {deleted:?}): a revision still in force (active {active_version}): {revision}"
        )),
    }
}

/// A global `UpdateConfig` that Fort's gate refuses (ICP-002, `global_policy_forbidden`), as the
/// real gateway answers it with Fort's `fort` binding in place.
fn forbidden(g: &Grpc) -> Res<()> {
    let set = g.call(
        "UpdateConfig",
        &json!({"global": true, "policy": {"version": 1}}),
    )?;
    match set {
        Err(s) if s.message.contains("global_policy_forbidden") => Ok(()),
        other => Err(format!(
            "a global UpdateConfig was not refused as global_policy_forbidden: {other:?}"
        )),
    }
}

/// The smallest global policy.
fn policy_a() -> Value {
    json!({"version": 1})
}

/// A global policy that differs from [`policy_a`].
fn policy_b() -> Value {
    json!({
        "version": 1,
        "filesystem": {"includeWorkdir": false, "readOnly": ["/usr"], "readWrite": ["/tmp"]},
        "landlock": {"compatibility": "best_effort"},
    })
}

/// A global status answer as the record of the run keeps it, raw.
fn answer_json(answer: &Answer) -> Value {
    match answer {
        Answer::Refused(s) => json!({"code": s.code, "message": s.message}),
        Answer::Revision {
            active_version,
            revision,
            ..
        } => json!({"activeVersion": active_version, "revision": revision}),
    }
}

/// One global `UpdateConfig`, then the status answer after it; both are kept raw in `log`.
fn change(g: &Grpc, log: &mut Vec<Value>, label: &str, body: &Value) -> Res<Answer> {
    let update = g.call("UpdateConfig", body)?;
    let answer = global_status(g, &json!({}))?;
    log.push(json!({
        "step": label,
        "update": format!("{update:?}"),
        "status": answer_json(&answer),
    }));
    ensure(
        update.is_ok(),
        format!("{label}: the global UpdateConfig was refused: {update:?}"),
    )?;
    Ok(answer)
}

/// After a set: an OK answer with a revision that is not `SUPERSEDED`, which is what Fort's
/// `global_policy_active` reads as in force (SPA-647). `active_version` is never required: it
/// stays 0 on v0.1.5 (runs 22 and 25).
fn in_force(label: &str, answer: &Answer) -> Res<()> {
    match answer {
        // A status that is missing is not "in force": the runs recorded `LOADED`.
        Answer::Revision { status, .. }
            if !status.is_empty() && !status.ends_with("SUPERSEDED") =>
        {
            Ok(())
        }
        other => Err(format!(
            "{label}: expected a revision in force, got {}",
            answer_json(other)
        )),
    }
}

/// After a delete: the same revision kept as history, `SUPERSEDED` with `active_version` 0
/// (run 25).
fn deleted(label: &str, answer: &Answer) -> Res<()> {
    match answer {
        Answer::Revision {
            status,
            active_version: 0,
            ..
        } if status.ends_with("SUPERSEDED") => Ok(()),
        other => Err(format!(
            "{label}: expected SUPERSEDED with active_version 0, got {}",
            answer_json(other)
        )),
    }
}

/// SPA-647's P1 (Fable): does a set after a delete come back as a revision in force on the real
/// gateway, or is the latest revision left `SUPERSEDED`? Two sequences, each answer kept raw:
/// set A, delete, set A again, delete; and set A, delete, set B, delete.
fn sequences(g: &Grpc, log: &mut Vec<Value>) -> Res<()> {
    let set = |policy: Value| json!({"global": true, "policy": policy});
    let delete = json!({"global": true, "settingKey": "policy", "deleteSetting": true});
    for (name, second) in [
        ("set A, delete, set A again", policy_a()),
        ("set A, delete, set B", policy_b()),
    ] {
        let label = |what: &str| format!("{name}: {what}");
        let first = change(g, log, &label("set A"), &set(policy_a()))?;
        in_force(&label("set A"), &first)?;
        let gone = change(g, log, &label("delete"), &delete)?;
        deleted(&label("delete"), &gone)?;
        let again = change(g, log, &label("second set"), &set(second))?;
        in_force(&label("second set"), &again)?;
        let gone = change(g, log, &label("delete again"), &delete)?;
        deleted(&label("delete again"), &gone)?;
    }
    Ok(())
}

/// The raw answers of [`sequences`], in the step's notes and in `global-policy-answers.json`.
fn keep_answers(ctx: &mut Ctx, log: &[Value]) -> Res<()> {
    let text = serde_json::to_string_pretty(log).map_err(|e| e.to_string())?;
    ctx.notes
        .insert("global_policy_answers".to_owned(), text.clone());
    let path = ctx.artefact("global-policy-answers.json")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// `e2e_global_policy_absence_vs_active`: with no global policy the gateway answers `NOT_FOUND`;
/// a request it refuses is an error that is not `NOT_FOUND` (read as absence by the exact code
/// only); Fort's gate refuses a global `UpdateConfig` (ICP-002); and, with Fort's `UpdateConfig`
/// binding dropped for a short window (as the foreign sandbox's), a global `UpdateConfig` makes
/// the gateway answer a revision (`LOADED` at once; its `active_version` stays 0), and two
/// sequences (set A, delete, set A again; set A, delete, set B) show each answer after every
/// step, kept raw in `global-policy-answers.json`; the policy is cleared again before the window
/// closes (an active global policy would stop every agent, row 29).
pub fn e2e_global_policy_absence_vs_active(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-010
    // contract: ICP-002
    let g = Grpc::operator(&ctx.env.root);
    absent(&g, "before any global policy")?;
    // A request the gateway refuses is an error, and says so with a status of its own.
    let bad = global_status(&g, &json!({"sandbox": "no-such-sandbox"}))?;
    ensure(
        matches!(&bad, Answer::Refused(s) if s.code != "NotFound"),
        "a global request naming a sandbox was answered with a revision or as if there were no global policy",
    )?;
    forbidden(&g)?;
    absent(&g, "after Fort refused a global policy")?;
    let (window, refused) = ForeignWindow::open_without(ctx, UPDATE_CONFIG)?;
    if let Some(why) = refused {
        // `[live]`: never green, never skipped; the halves above did run.
        ctx.notes.insert(
            "global_blocked".to_owned(),
            format!("the gateway did not come up with the edited allowlist: {why}"),
        );
        ctx.steps.block("[live]");
        return window.close(ctx);
    }
    let mut log = Vec::new();
    let result = sequences(&g, &mut log);
    // Always put it back: an active global policy would stop every agent (row 29).
    let cleared = clear(&g);
    let kept = keep_answers(ctx, &log);
    // While the policy was active Fort stopped every agent (row 29), and once it is cleared Fort
    // starts them again. The window's close restarts the gateway, and doing that on top of those
    // starts strands the sandboxes (control run 38, SPA-660): so the agents must be running again
    // first. That is Fort's own recovery from row 29, waited for as long as it takes (coordinator
    // decision on #216). Skipped only if the policy could not be cleared: the agents stay stopped.
    let recovered = if cleared.is_ok() {
        agents_back(ctx, 0)
    } else {
        Ok(())
    };
    let closed = window.close(ctx);
    kept?;
    result?;
    cleared?;
    recovered?;
    closed
}
