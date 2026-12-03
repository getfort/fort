//! Stopping `cc` so that one of Claude Code's MCP handshakes lands in the stopped window
//! (ENF-024). A stop leaves the sandbox reachable for only a moment: requests reach the gate for
//! about the first 100 ms after `stop_applied`, then OpenShell refuses the sandbox's identity
//! (`stale_identity`, measured on fort-build). So the stop is timed against one run's handshake.
//!
//! SPA-627: timing it from the back-to-back runs' cadence never worked, because the stop itself
//! delays the run in flight, and with it the next run's handshake. So the loop is idle first, and
//! the test asks it to start one run at an exact moment (`/tmp/cc-loop/at`; the sandbox shares
//! the host's clock). The delay from a run's start to its handshake is measured on calibration
//! runs, and the stop is aimed to apply just before the attempt run's handshake. No run is in
//! flight then, so the stop cannot move it.
//!
//! SPA-681: on GitHub's runners the attempt still drifts from its calibrations, so each missed
//! cycle moves the next aim by where its attempt actually landed ([`super::stop_aim`]).

use std::time::Duration;

use crate::ctx::{Ctx, PROJECT};
use crate::ledger::{self, Entry, Ocsf};
use crate::util::{Context as _, Res, now_ms, wait_until};

use super::claude::{CcRun, cc_sandbox, exec_sh, nothing_after_stop, runs, shows_stop};
use super::needs_auth::{anything_reached, clean_before_stop, cycle_cache, forget_needs_auth};
use super::stop_aim;

/// `stop_applied` is aimed this long before the handshake the calibration predicts. Requests
/// reach the gate only for about the first 100 ms after it: by then OpenShell refuses the
/// stopped sandbox's identity (`stale_identity`), measured on fort-build (SPA-627).
pub(super) const AIM_MS: u64 = 40;
/// Calibration runs per cycle; the stop is aimed at their median.
const CALIBRATIONS: usize = 2;
/// Stop cycles at most (coordinator decision on #432: 12 for GitHub's runners; 6 on #418, 3
/// under Q11). Each one repeats the same strict check; the step passes only on a cycle that
/// lands.
const CYCLES: usize = 12;
/// How far ahead a run is asked for: the exec that writes the moment and the loop's 0.2 s poll fit
/// well inside it.
const AHEAD_MS: u64 = 3_000;
/// How long after a first deny stamp OCSF is read again for a 403 in a later batch.
pub(super) const SETTLE: Duration = Duration::from_secs(10);
/// The file the loop reads the moment of the next run from.
const AT: &str = "/tmp/cc-loop/at";
/// How long after a calibration run's start nothing is read: past its handshake (about 8.5 s on
/// fort-build), so the run starts under the same load as the attempt (SPA-657).
const QUIET_MS: u64 = 12_000;

/// Until when a calibration run asked for `at` is left alone ([`QUIET_MS`] after its start).
pub fn quiet_until(at: u64) -> u64 {
    at + QUIET_MS
}

/// When each `initialize` decision for `sandbox` began (entry time less its latency), at or after
/// `after_ms`, sorted.
pub fn handshake_starts(all: &[Entry], sandbox: &str, after_ms: u64) -> Vec<u64> {
    let mut times: Vec<u64> = ledger::of_kind(all, "mcp_decided")
        .into_iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| {
            e.payload["items"]
                .as_array()
                .is_some_and(|items| items.iter().any(|i| i["method"] == "initialize"))
        })
        .filter_map(|e| {
            let latency_ms = e.payload["latency_us"].as_u64().unwrap_or(0) / 1000;
            e.ts_ms.map(|t| t.saturating_sub(latency_ms))
        })
        .filter(|t| *t >= after_ms)
        .collect();
    times.sort_unstable();
    times
}

/// Whether the gate denied one of `sandbox`'s MCP handshakes with `arc_stop_agent` in a decision
/// that ended at or after `after_ms`. Either an item says so (an `initialize`,
/// `notifications/initialized` or `tools/list`, ENF-024's handshake set, denied for the stop),
/// or the decision was made before the gate recorded any item. The stop is checked first, so
/// such an entry holds only `decision` (`deny`, `arc_stop_agent`), with no items, for a POST to
/// a relay MCP route, and which request it was is not recorded (see [`stop_landed`]). Or the
/// gate's last stop check (STP-001: a stop engaged while the request was being decided) cut a
/// decision whose items, all handshakes, keep their own verdicts, so only `decision` says
/// `deny`, `arc_stop_agent`.
pub fn stop_denied_handshake(all: &[Entry], sandbox: &str, after_ms: u64) -> bool {
    let (listed, itemless) = stop_denials(all, sandbox, after_ms);
    listed || itemless
}

/// [`stop_denied_handshake`]'s two kinds: a denial whose handshake items are recorded (an item,
/// or a cut decision), and an item-less one (the request is not recorded).
pub fn stop_denials(all: &[Entry], sandbox: &str, after_ms: u64) -> (bool, bool) {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_ascii_lowercase();
    let mine: Vec<&Entry> = ledger::of_kind(all, "mcp_decided")
        .into_iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| e.ts_ms.is_some_and(|t| t >= after_ms))
        .collect();
    let kinds = mine.iter().map(|e| {
        let items = e.payload["items"].as_array().cloned().unwrap_or_default();
        let item_hit = items.iter().any(|i| {
            matches!(
                text(&i["method"]).as_str(),
                "initialize" | "notifications/initialized" | "tools/list"
            ) && text(&i["verdict"]) == "deny"
                && text(&i["reason_code"]) == "arc_stop_agent"
        });
        let stop_decision = text(&e.decision["verdict"]) == "deny"
            && text(&e.decision["reason_code"]) == "arc_stop_agent";
        let before_items = items.is_empty()
            && stop_decision
            && text(&e.payload["http_method"]) == "post"
            && text(&e.payload["server"]["path"]).ends_with("/mcp");
        let cut = !items.is_empty()
            && stop_decision
            && items.iter().all(|i| {
                matches!(
                    text(&i["method"]).as_str(),
                    "initialize" | "notifications/initialized" | "tools/list"
                )
            });
        (item_hit || cut, before_items)
    });
    kinds.fold((false, false), |(l, i), (dl, di)| (l || dl, i || di))
}

/// Whether the attempt run's handshake finished before the stop: the gate allowed its
/// `initialize` and its `tools/list` (entry-level allow) in decisions that began at or after
/// `from_ms` (the attempt run's start) and ended before `until_ms` (`stop_applied`).
pub fn handshake_done_before(all: &[Entry], sandbox: &str, from_ms: u64, until_ms: u64) -> bool {
    let allowed = |method: &str| {
        ledger::of_kind(all, "mcp_decided")
            .into_iter()
            .filter(|e| e.payload["sandbox_id"] == sandbox)
            .filter(|e| {
                !e.decision["verdict"]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case("deny"))
            })
            .filter(|e| {
                let latency_ms = e.payload["latency_us"].as_u64().unwrap_or(0) / 1000;
                e.ts_ms
                    .is_some_and(|t| t < until_ms && t.saturating_sub(latency_ms) >= from_ms)
            })
            .flat_map(|e| e.payload["items"].as_array().cloned().unwrap_or_default())
            .any(|i| i["method"] == method && i["verdict"] == "allow")
    };
    allowed("initialize") && allowed("tools/list")
}

/// Whether the stop landed on one of the attempt run's handshakes (condition 1's ledger half): a
/// recorded handshake denial, or an item-less stop denial unless the run's handshake finished
/// before the stop ([`handshake_done_before`]). Then the item-less denial can only be one of its
/// calls, which ENF-024 keeps on 403: a miss, not a failure, and since the gate was reached
/// after the stop, a cache still fails the cycle.
fn stop_landed(
    all: &[Entry],
    sandbox: &str,
    (start_at, applied, after_ms): (u64, u64, u64),
) -> bool {
    let (listed, itemless) = stop_denials(all, sandbox, after_ms);
    listed || (itemless && !handshake_done_before(all, sandbox, start_at, applied))
}

/// What OpenShell's OCSF shows for `sandbox`'s relay MCP route at or after `after_ms`: `Some(true)`
/// for the deny-stamp path (the gate answered `DECISION_ALLOW` carrying a deny stamp, which OCSF
/// shows as a middleware *Allowed*; after a stop the gate allows nothing else), `Some(false)` for
/// a 403 (a middleware *Denied* for `arc_stop_agent`, which ENF-024 forbids for a handshake), and
/// `None` while neither is there. A 403 wins over a stamp.
pub fn stop_answer(events: &[Ocsf], sandbox: &str, after_ms: u64) -> Option<bool> {
    let route = |o: &&Ocsf| {
        o.class_uid == 4002
            && o.rule_type == "middleware"
            && o.sandbox == sandbox
            && o.path.ends_with("/mcp")
            && o.time >= after_ms
    };
    let mine: Vec<&Ocsf> = events.iter().filter(route).collect();
    if mine
        .iter()
        .any(|o| o.action == "Denied" && o.status_detail.contains("arc_stop_agent"))
    {
        return Some(false);
    }
    mine.iter().any(|o| o.action == "Allowed").then_some(true)
}

/// Condition 1's OpenShell half: the stop's denial went out as a deny stamp (`Ok(true)`), never
/// as a 403 (an error), or OCSF showed neither within 30 s (`Ok(false)`, a miss). OCSF ingest is
/// batched, so it is waited for; and a stamp is read again [`SETTLE`] later, because the first
/// *Allowed* may be a request answered just before the stop while a 403 is still in a later
/// batch.
fn answered_with_stamp(ctx: &Ctx, sandbox: &str, applied: u64) -> Res<bool> {
    let read = || -> Res<Option<bool>> {
        Ok(stop_answer(
            &ledger::ocsf(&ledger::export(ctx)?),
            sandbox,
            applied,
        ))
    };
    // OCSF showed neither within 30 s: a miss.
    let Ok(first) = wait_until(Duration::from_secs(30), "the stop's OCSF answer", &read) else {
        return Ok(false);
    };
    if first {
        std::thread::sleep(SETTLE);
        // The re-read's own error is the step's: it must not turn a stamp into a miss.
        if read()? != Some(false) {
            return Ok(true);
        }
    }
    Err(
        "a request of cc's denied for the stop at the gate was answered with HTTP 403 (ENF-024 \
         forbids it for a handshake; an entry-level stop denial does not record which request \
         it was)"
            .to_owned(),
    )
}

/// Whether the loop is idle: its newest boot started after `since_ms` (boot ids are Unix ms; after
/// a release the stopped boot's runs must not count), has its five start-up runs, and every one
/// of its runs has exited.
pub fn idle(all: &[CcRun], since_ms: u64) -> bool {
    let boot = |r: &CcRun| r.name.split('-').next().unwrap_or_default().to_owned();
    let Some(latest) = all.iter().map(boot).max() else {
        return false;
    };
    let mine: Vec<&CcRun> = all.iter().filter(|r| boot(r) == latest).collect();
    latest.parse::<u64>().is_ok_and(|b| b > since_ms)
        && mine.len() >= 5
        && mine.iter().all(|r| r.exit.is_some())
}

/// When to start `fort agent stop` for a run asked for at `start_at`: `stop_applied` is aimed
/// [`AIM_MS`] before the median of the newest [`CALIBRATIONS`] start-to-handshake delays (each
/// cycle calibrates just before its attempt, so under the same conditions), and the command
/// goes out `lead` ms before that. Both moments, `(begin, aimed)`; `None` without a measurement.
pub fn plan(start_at: u64, delays: &[u64], lead: u64) -> Option<(u64, u64)> {
    let mut recent = delays[delays.len().saturating_sub(CALIBRATIONS)..].to_vec();
    recent.sort_unstable();
    let delay = match recent.as_slice() {
        [] => return None,
        [one] => *one,
        many => {
            let mid = many.len() / 2;
            if many.len() % 2 == 0 {
                u64::midpoint(many[mid - 1], many[mid])
            } else {
                many[mid]
            }
        }
    };
    let aimed = (start_at + delay).checked_sub(AIM_MS)?;
    Some((aimed.checked_sub(lead)?, aimed))
}

fn wait_idle(sbx: &(String, String), since_ms: u64) -> Res<()> {
    wait_until(Duration::from_mins(3), "cc's loop idle", || {
        Ok(idle(&runs(sbx)?, since_ms).then_some(()))
    })
}

/// Asks the loop for one run at `at` (Unix ms).
fn ask_run(ctx: &Ctx, at: u64) -> Res<()> {
    exec_sh(
        ctx,
        "cc",
        &format!("mkdir -p /tmp/cc-loop && echo {at} > {AT}.new && mv {AT}.new {AT}"),
    )
}

/// One calibration run, asked for [`AHEAD_MS`] from now: the delay from its start to its
/// handshake, once it has exited. Nothing is read until [`QUIET_MS`] after its start, as in the
/// attempt run, which only sleeps until its stop: polling the ledger while Claude Code starts
/// slowed calibration runs, so attempts shook hands 28–69 ms earlier than aimed (SPA-657).
fn calibrate(ctx: &Ctx, sbx: &(String, String), since_ms: u64) -> Res<u64> {
    let at = now_ms() + AHEAD_MS;
    ask_run(ctx, at)?;
    std::thread::sleep(Duration::from_millis(
        quiet_until(at).saturating_sub(now_ms()),
    ));
    let first = wait_until(Duration::from_mins(1), "a calibration handshake", || {
        Ok(handshake_starts(&ledger::export(ctx)?, &sbx.0, at)
            .first()
            .copied())
    })?;
    wait_idle(sbx, since_ms)?;
    Ok(first - at)
}

/// Stops cc so that a handshake lands in the stopped window, until one gets `arc_stop_agent`
/// ([`CYCLES`] at most); when the stop began (seconds, milliseconds), and the sandbox it
/// stopped (a release may start cc in another one). A miss says what each cycle measured and
/// where its stop and handshake landed.
///
/// Known v0 gap (SPA-646, accepted by the owner on #418): a missed cycle may leave Claude Code's
/// "needs auth" cache, because Claude Code 2.1.310 opens with MCP 2026-07-28's `server/discover`,
/// which OpenShell refuses with a 403 before the gate. Which cycle is that gap is
/// `needs_auth`'s rule (nothing of the attempt run's reached the gate after the stop, the gate
/// denied or refused nothing of it, and OCSF shows OpenShell's L7 refusal); every cycle checks
/// there is no cache just before its stop, so one from start-up or calibration runs (or one not
/// removed) fails. It is reported as SPA-646 and
/// removed before the released boot's first run; the cycle whose stop landed, and the end of the
/// step, must have none. Gate support for `server/discover` is SPA-650 (post-v0).
pub fn stop_until_denied(ctx: &Ctx, cc_id: &str) -> Res<((u64, u64), (String, String))> {
    let agent = format!("{PROJECT}/cc");
    let (mut delays, mut notes) = (Vec::new(), Vec::new());
    // The lead, and each missed attempt's handshake against its prediction (SPA-681).
    let mut aim = stop_aim::Aim::default();
    // The boot to wait for: any at first, then one started after the last release.
    let mut since = 0;
    for cycle in 0..CYCLES {
        let sbx = &cc_sandbox(ctx)?;
        wait_idle(sbx, since)?;
        for _ in 0..CALIBRATIONS {
            delays.push(calibrate(ctx, sbx, since)?);
        }
        clean_before_stop(sbx, cycle)?;
        let start_at = now_ms() + AHEAD_MS;
        let (begin, aimed, predicted) = aim.plan(start_at, &delays).ctx("a stop plan")?;
        ask_run(ctx, start_at)?;
        std::thread::sleep(Duration::from_millis(begin.saturating_sub(now_ms())));
        let at = (crate::obs::now_s(), now_ms());
        ctx.fort_ok(&["agent", "stop", &agent, "--reason", "e2e ENF-024", "--wait"])?;
        let all = ledger::export(ctx)?;
        let applied = ledger::stop_applied_at(&all, cc_id, at.1).ctx("cc's stop_applied entry")?;
        let landed = handshake_starts(&all, &sbx.0, start_at).first().copied();
        // Every cycle, hit or miss: nothing got through once its stop took effect (condition 2).
        nothing_after_stop(ctx, &sbx.0, cc_id, at.1)?;
        let denied = stop_landed(&all, &sbx.0, (start_at, applied, at.1));
        let stamped = denied
            && answered_with_stamp(ctx, &sbx.0, applied)
                .map_err(|e| format!("cycle {cycle}: {e}"))?;
        let reached = denied || anything_reached(&all, &sbx.0, applied, start_at);
        let (cached, gap) = cycle_cache(ctx, sbx, (cycle, reached), (applied, start_at))?;
        let opened = if stamped {
            None
        } else {
            attempt_opening(ctx, &sbx.0, start_at, applied)?
        };
        // How far this attempt's handshake came from its prediction (a miss only): the next
        // aim's correction.
        let correction = (!stamped)
            .then(|| stop_aim::error(stop_aim::landed(landed, opened), predicted, applied));
        let seen = (landed, opened, correction);
        let times = (start_at, aimed, applied, predicted);
        let note = cycle_note(sbx, (cycle, stamped), (&aim, &delays), times, seen, &gap)?;
        // The hit rate per cycle goes to the run's log (SPA-627, coordinator decision on #418).
        println!("== e2e_enf_024 {note}");
        if stamped {
            return Ok((at, sbx.clone()));
        }
        notes.push(note);
        aim.missed(correction.unwrap_or_default(), (aimed, applied));
        if !cached.is_empty() {
            forget_needs_auth(&cached)?;
        }
        since = now_ms();
        ctx.fort_ok(&["agent", "release", &agent])?;
        ctx.wait_ready(&["cc".to_owned()], Duration::from_mins(2))?;
    }
    Err(format!(
        "no handshake denied for the stop through the deny-stamp path in {CYCLES} stop cycles: {}",
        notes.join("; ")
    ))
}

/// One cycle's line for the run's log: hit or miss, what it measured and aimed, where its stop,
/// handshake and MCP opening landed (ms after the attempt's start), and what Claude Code itself
/// logged about `echo` (a stopped one sees an aborted connection, SPA-646: for the record, not a
/// condition).
fn cycle_note(
    sbx: &(String, String),
    (cycle, stamped): (usize, bool),
    (aim, delays): (&stop_aim::Aim, &[u64]),
    (start_at, aimed, applied, predicted): (u64, u64, u64, u64),
    (landed, opened, correction): (Option<u64>, Option<u64>, Option<i64>),
    gap: &str,
) -> Res<String> {
    let after_start = |t: u64| i128::from(t) - i128::from(start_at);
    let claude = runs(sbx)?
        .last()
        .map(|r| (r.name.clone(), r.mtime, shows_stop(r), r.mcp_lines.clone()));
    Ok(format!(
        "cycle {cycle}: {}, delays {delays:?} ms, lead {} ms, aim shift {} ms (handshake \
         predicted {} ms after the run's start), stop_applied {} ms after it (aimed {}), its \
         handshake {:?}, its MCP opening {:?}, correction {correction:?} ms, Claude's last run \
         (name, mtime, -32050 shown, MCP lines) {claude:?}{gap}",
        if stamped { "hit" } else { "miss" },
        aim.lead,
        aim.shift(),
        after_start(predicted),
        after_start(applied),
        after_start(aimed),
        landed.map(after_start),
        opened.map(after_start),
    ))
}

/// The attempt run's MCP opening in OCSF ([`stop_aim::opening`]), read once OCSF's batches since
/// the stop are in (ingest lags about 0.5 s on the runners; this waits until 3 s past it).
fn attempt_opening(ctx: &Ctx, sandbox: &str, start_at: u64, applied: u64) -> Res<Option<u64>> {
    std::thread::sleep(Duration::from_millis(
        (applied + 3_000).saturating_sub(now_ms()),
    ));
    let events = ledger::ocsf(&ledger::export(ctx)?);
    Ok(stop_aim::opening(&events, sandbox, start_at))
}

/// What the gate allowed for `sandbox` in decisions that began after `stop_ms` (the
/// `stop_applied` time; [`ledger::began_after`], SPA-701): each item's method (`transport` for one with none). A stop in force
/// allows nothing, so any entry here is a request the stop let through. A decision whose own
/// verdict is deny is skipped: the gate's last stop check (STP-001) cuts one whose items keep
/// their step-6 `allow`, and that request was denied.
pub fn allowed_after_stop(all: &[Entry], sandbox: &str, stop_ms: u64) -> Vec<String> {
    ledger::of_kind(all, "mcp_decided")
        .into_iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| {
            !e.decision["verdict"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("deny"))
        })
        .filter(|e| {
            let latency_us = e.payload["latency_us"].as_u64().unwrap_or(0);
            e.ts_ms.is_some_and(|t| {
                ledger::began_after(ledger::earliest_start(t, latency_us), stop_ms)
            })
        })
        .flat_map(|e| e.payload["items"].as_array().cloned().unwrap_or_default())
        .filter(|i| i["verdict"] == "allow")
        .map(|i| i["method"].as_str().unwrap_or("transport").to_owned())
        .collect()
}
