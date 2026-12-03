//! ENF-024's "needs auth" cache checks, and the v0 gap the owner accepted on #418 (SPA-646):
//! Claude Code 2.1.310 opens with MCP 2026-07-28's `server/discover`, which OpenShell's L7
//! refuses with a 403 before the gate, so a stop during Claude Code's fallback to an older
//! `initialize` may leave the cache. Only a cycle where nothing of the attempt run's reached the
//! gate after the stop, the gate denied or refused nothing of it, and OCSF shows OpenShell's own
//! L7 refusal of its 2026-07-28 opening can be that gap; its cache is reported and removed before
//! the next boot's first run. Gate support for `server/discover` is SPA-650 (post-v0). The same
//! accepted symptom has a second cause: the relay refusing, after the stop, a handshake the gate
//! allowed just before it (`403 relay_agent_stopped`, or 599 for one cut in flight). A cache is
//! forgiven only when the settled evidence shows one of the two causes, and is labelled with it
//! ([`cache_verdict`], SPA-657; the relay's answer itself is SPA-658, post-v0). One that shows
//! neither fails the step.

use std::collections::HashMap;
use std::time::Duration;

use crate::ctx::Ctx;
use crate::ledger::{self, Entry, Ocsf};
use crate::obs::{read_file, sandbox_containers, untar};
use crate::util::{Res, ensure, wait_until};

use super::stop_timing::SETTLE;

/// Condition 3 for one cycle: no "needs auth" cache once any of the sandbox's requests reached
/// the gate after the stop (`reached`: the hit cycle, a cycle whose OCSF answer never came, and
/// one whose request the gate denied for another reason; it is checked again at the end). Only
/// the v0 gap the owner accepted on #418 (SPA-646, see the module doc) is forgiven, as
/// [`cache_verdict`] decides on the export [`settled`] reads: the containers holding its cache,
/// and the note for the cycle's line.
pub(super) fn cycle_cache(
    ctx: &Ctx,
    sbx: &(String, String),
    (cycle, reached): (usize, bool),
    (applied, start_at): (u64, u64),
) -> Res<(Vec<String>, String)> {
    let cached = needs_auth_cached(sbx)?;
    let evidence = if reached || cached.is_empty() {
        None
    } else {
        Some(
            settled(ctx, &sbx.0, applied, start_at)
                .map_err(|e| format!("cycle {cycle}: {cached:?} cached `needs auth`: {e}"))?,
        )
    };
    let cause = cache_verdict(reached, !cached.is_empty(), evidence)
        .map_err(|e| format!("cycle {cycle}: {cached:?} cached `needs auth`: {e}"))?;
    Ok((cached.clone(), gap_note(&cached, cause)))
}

/// What the export settled after a cycle's stop shows about its cache ([`settle`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// OCSF showed no L7 refusal of the attempt run's 2026-07-28 opening ([`gap_refusal_seen`]).
    NoGapRefusal,
    /// It did; what else the export shows.
    Settled(Settled),
}

/// The settled export of a cycle whose opening OpenShell's L7 refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settled {
    /// Something of the attempt run's reached the gate after the stop ([`anything_reached`]).
    pub reached: bool,
    /// The relay refused a handshake the gate allowed before the stop ([`relay_refused_handshake`]).
    pub relay_refused: bool,
    /// The gate decided any request of the attempt run's ([`attempt_decided`]).
    pub attempt_decided: bool,
}

/// Which of the accepted gap's two causes a forgiven cache shows (SPA-646).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GapCause {
    /// The relay refused a handshake the gate allowed just before the stop.
    Relay,
    /// OpenShell's L7 refused the 2026-07-28 opening, and the stop landed before the fallback's
    /// `initialize` reached the gate (design/02, "the stop lands between the two").
    OpenShell,
}

/// The verdict on a cycle's cache: `Ok(None)` without one, `Ok(Some(cause))` for a cache the
/// accepted gap explains, and an error otherwise. Forgiven only when nothing reached the gate
/// (`reached`, then the settled export's), OpenShell's L7 refusal is seen, and the settled export
/// shows one cause: the relay's refusal, or no gate decision of the attempt run's at all. Missing
/// evidence is never forgiven: a cache with no settled export, or one that shows neither cause.
pub fn cache_verdict(
    reached: bool,
    cached: bool,
    settled: Option<Evidence>,
) -> Result<Option<GapCause>, String> {
    if !cached {
        return Ok(None);
    }
    let after_stop = "after a request reached the gate after the stop, or the gate denied one of \
                      the attempt run's";
    if !cache_allowed(reached, cached) {
        return Err(after_stop.to_owned());
    }
    let Some(evidence) = settled else {
        return Err(
            "no settled export was read, so the cache is not shown to be the SPA-646 gap"
                .to_owned(),
        );
    };
    let Evidence::Settled(s) = evidence else {
        return Err(
            "OCSF showed no L7 refusal of the attempt run's 2026-07-28 opening within 30 s, so \
             the cycle is not shown to be the SPA-646 gap (slow OCSF ingest or new OpenShell \
             wording would also do this)"
                .to_owned(),
        );
    };
    if s.reached {
        return Err(after_stop.to_owned());
    }
    if s.relay_refused {
        Ok(Some(GapCause::Relay))
    } else if !s.attempt_decided {
        Ok(Some(GapCause::OpenShell))
    } else {
        Err(
            "unexplained needs-auth cache: the gate decided requests of the attempt run's and the \
             relay refused none of its handshakes, so neither of the SPA-646 gap's causes is shown"
                .to_owned(),
        )
    }
}

/// The cycle line's note for a forgiven cache, naming its cause (SPA-646). None without a cache.
pub fn gap_note(cached: &[String], cause: Option<GapCause>) -> String {
    let cause = match (cached.is_empty(), cause) {
        (false, Some(GapCause::Relay)) => {
            "relay refused a handshake allowed just before the stop (same accepted gap, SPA-646)"
        }
        (false, Some(GapCause::OpenShell)) => {
            "OpenShell refused the 2026-07-28 opening before the gate (SPA-646)"
        }
        _ => return String::new(),
    };
    format!(
        "; SPA-646: {cached:?} cached `needs auth`, {cause}, removed before the next boot's first \
         run"
    )
}

/// Whether a cycle may end with a "needs auth" cache: only when nothing reached the gate after
/// its stop (`reached` false), the v0 gap accepted on #418 (SPA-646). Without a cache, always.
pub fn cache_allowed(reached: bool, cached: bool) -> bool {
    !(reached && cached)
}

/// Whether the gate decided any of `sandbox`'s requests (`mcp_decided` or `tool_call_decided`)
/// in a decision that ended at or after `stop_ms` (the `stop_applied` time), whatever its verdict
/// or reason. Ended, not began: a decision in flight when the stop engaged is cut by the gate's
/// last stop check, so it reached the gate after the stop too.
pub fn reached_gate_after(all: &[Entry], sandbox: &str, stop_ms: u64) -> bool {
    all.iter()
        .filter(|e| e.kind == "mcp_decided" || e.kind == "tool_call_decided")
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .any(|e| e.ts_ms.is_some_and(|t| t >= stop_ms))
}

/// Whether the gate decided any of `sandbox`'s requests (`mcp_decided` or `tool_call_decided`,
/// any verdict) in a decision that ended at or after the attempt run's start `start_at`. A
/// decision whose time cannot be read counts as decided: missing evidence never shows "no gate
/// decision", the OpenShell cause's evidence.
pub fn attempt_decided(all: &[Entry], sandbox: &str, start_at: u64) -> bool {
    all.iter()
        .filter(|e| e.kind == "mcp_decided" || e.kind == "tool_call_decided")
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .any(|e| e.ts_ms.is_none_or(|t| t >= start_at))
}

/// Whether anything of the attempt run's could explain a cache other than the v0 gap: a gate
/// decision that ended after the stop ([`reached_gate_after`]), a denial the gate recorded since
/// the attempt run's start at `start_at` ([`gate_denied_since`]), or a 403 from the gate (an
/// OpenShell middleware *Denied*, which covers refusals the gate records no decision for, such as
/// admission overload) since then. The gap's own 403 is OpenShell's L7 refusing
/// `server/discover`, which is not a middleware event.
pub(super) fn anything_reached(all: &[Entry], sandbox: &str, applied: u64, start_at: u64) -> bool {
    reached_gate_after(all, sandbox, applied)
        || gate_denied_since(all, sandbox, start_at)
        || gate_refused_since(&ledger::ocsf(all), sandbox, start_at)
}

/// [`Evidence`] from one export (`all`, and `events` its OCSF).
pub fn settle(
    all: &[Entry],
    events: &[Ocsf],
    sandbox: &str,
    (applied, start_at): (u64, u64),
) -> Evidence {
    if !gap_refusal_seen(events, sandbox, start_at) {
        return Evidence::NoGapRefusal;
    }
    Evidence::Settled(Settled {
        reached: anything_reached(all, sandbox, applied, start_at),
        relay_refused: relay_refused_handshake(all, sandbox, start_at, applied),
        attempt_decided: attempt_decided(all, sandbox, start_at),
    })
}

/// [`settle`] on a fresh export once OCSF holds the gap's own evidence: OpenShell's L7 refusing
/// the attempt run's 2026-07-28 opening ([`gap_refusal_seen`]). OCSF ingest is batched, so the
/// export taken right after the stop may not hold it, nor a later 403 of the attempt run's, nor a
/// slow relay result; it waits up to 30 s for the refusal, then [`SETTLE`] for a later batch.
/// Without that refusal, [`Evidence::NoGapRefusal`], and [`cache_verdict`] fails the cycle.
fn settled(ctx: &Ctx, sandbox: &str, applied: u64, start_at: u64) -> Res<Evidence> {
    let seen = wait_until(
        Duration::from_secs(30),
        "the attempt run's L7 refusal",
        || {
            let events = ledger::ocsf(&ledger::export(ctx)?);
            Ok(gap_refusal_seen(&events, sandbox, start_at).then_some(()))
        },
    );
    if seen.is_err() {
        return Ok(Evidence::NoGapRefusal);
    }
    std::thread::sleep(SETTLE);
    let all = ledger::export(ctx)?;
    Ok(settle(
        &all,
        &ledger::ocsf(&all),
        sandbox,
        (applied, start_at),
    ))
}

/// How long before `stop_applied` a handshake decision may have ended and still be the relay
/// race: the recorded races ended 3–35 ms before it, and the owner's acceptance on #418 covers a
/// stop within about 0.1 s of connecting. An unanswered handshake further back has another cause
/// (the relay writes no result for any pre-forward rejection), so it is not forgiven.
pub const RELAY_RACE_MS: u64 = 200;

/// Whether the relay refused one of the attempt run's handshakes that the gate allowed just
/// before the stop: an allowed `mcp_decided` of `sandbox`'s (no entry-level deny, every item a
/// handshake allowed) with a `decision_id`, that began at or after `start_at` and ended before
/// `applied` but no more than [`RELAY_RACE_MS`] before it, and that has no `tool_call_result`, or
/// one with status 599. The relay records none
/// for a request it refuses because the agent is stopped (design/10 §3.7 step 9,
/// `403 relay_agent_stopped`), and 599 for one it cuts in flight; any other status is the tool
/// server's answer, not this cause. Read on an export taken after [`SETTLE`], so a slow result is
/// in it.
pub fn relay_refused_handshake(all: &[Entry], sandbox: &str, start_at: u64, applied: u64) -> bool {
    let mut results: HashMap<&str, Vec<Option<u64>>> = HashMap::new();
    for e in ledger::of_kind(all, "tool_call_result") {
        if let Some(id) = e.payload["decision_id"].as_str() {
            results
                .entry(id)
                .or_default()
                .push(e.payload["status"].as_u64());
        }
    }
    ledger::of_kind(all, "mcp_decided")
        .into_iter()
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| {
            !e.decision["verdict"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("deny"))
        })
        .filter(|e| {
            e.payload["items"].as_array().is_some_and(|items| {
                !items.is_empty()
                    && items.iter().all(|i| {
                        i["verdict"] == "allow"
                            && matches!(
                                i["method"].as_str(),
                                Some("initialize" | "notifications/initialized" | "tools/list")
                            )
                    })
            })
        })
        .filter(|e| {
            let latency_ms = e.payload["latency_us"].as_u64().unwrap_or(0) / 1000;
            e.ts_ms.is_some_and(|t| {
                t.saturating_sub(latency_ms) >= start_at
                    && t < applied
                    && applied - t <= RELAY_RACE_MS
            })
        })
        .filter_map(|e| e.payload["decision_id"].as_str())
        .any(|id| {
            results
                .get(id)
                .is_none_or(|statuses| statuses.contains(&Some(599)))
        })
}

/// Whether the gate recorded a denial (an entry-level verdict of deny) of one of `sandbox`'s
/// requests in a decision that ended at or after `since_ms`.
pub fn gate_denied_since(all: &[Entry], sandbox: &str, since_ms: u64) -> bool {
    all.iter()
        .filter(|e| e.kind == "mcp_decided" || e.kind == "tool_call_decided")
        .filter(|e| e.payload["sandbox_id"] == sandbox)
        .filter(|e| {
            e.decision["verdict"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case("deny"))
        })
        .any(|e| e.ts_ms.is_some_and(|t| t >= since_ms))
}

/// Whether OpenShell's OCSF shows its own L7 refusing `sandbox`'s MCP 2026-07-28 opening on a
/// relay MCP route at or after `since_ms`: the revision itself refused (the policy allows only
/// older ones), or `server/discover` as a method no policy permits (SPA-646's evidence).
pub fn gap_refusal_seen(events: &[Ocsf], sandbox: &str, since_ms: u64) -> bool {
    events.iter().any(|o| {
        o.class_uid == 4002
            && o.rule_type == "l7-mcp"
            && o.action == "Denied"
            && o.sandbox == sandbox
            && o.path.ends_with("/mcp")
            && o.time >= since_ms
            && (o.message.contains("2026-07-28") || o.message.contains("server/discover"))
    })
}

/// Whether OpenShell's OCSF shows a 403 from the gate (a middleware *Denied*) on `sandbox`'s relay
/// MCP route at or after `since_ms`.
pub fn gate_refused_since(events: &[Ocsf], sandbox: &str, since_ms: u64) -> bool {
    events.iter().any(|o| {
        o.class_uid == 4002
            && o.rule_type == "middleware"
            && o.action == "Denied"
            && o.sandbox == sandbox
            && o.path.ends_with("/mcp")
            && o.time >= since_ms
    })
}

/// No "needs auth" cache just before a cycle's stop, so only one that appears across the stop
/// counts as SPA-646. One here came from start-up or calibration runs, or a missed cycle's
/// cache was not removed: the error carries what `cc_loop.py` recorded of its removals.
pub(super) fn clean_before_stop(sbx: &(String, String), cycle: usize) -> Res<()> {
    no_needs_auth_cache(sbx).map_err(|e| {
        let mut forgot = Vec::new();
        for c in sandbox_containers(&sbx.0, &sbx.1).unwrap_or_default() {
            if let Ok(Some(tar)) = read_file(&c, "/tmp/cc-runs/forgot") {
                forgot.extend(
                    untar(&tar)
                        .into_iter()
                        .map(|f| String::from_utf8_lossy(&f.data).trim().to_owned()),
                );
            }
        }
        format!("cycle {cycle}, before its stop: {e} (cc_loop.py's removals: {forgot:?})")
    })
}

const NEEDS_AUTH: &str = "/tmp/cc-home/.claude/mcp-needs-auth-cache.json";

/// The containers of `cc`'s sandbox `(id, name)` whose kept filesystem holds Claude Code's "needs
/// auth" cache. An error when the filesystem was not kept.
pub(super) fn needs_auth_cached(sbx: &(String, String)) -> Res<Vec<String>> {
    let (mut kept, mut cached) = (false, Vec::new());
    for c in sandbox_containers(&sbx.0, &sbx.1)? {
        kept |= read_file(&c, "/tmp/cc-runs/boots")?.is_some();
        if read_file(&c, NEEDS_AUTH)?.is_some() {
            cached.push(c);
        }
    }
    ensure(kept, "the stopped sandbox's filesystem was not kept")?;
    Ok(cached)
}

/// Claude Code cached no "needs auth" for `echo` in `cc`'s kept filesystem (ENF-024's e2e
/// assertion: after the cycle whose stop landed, and at the end).
pub(super) fn no_needs_auth_cache(sbx: &(String, String)) -> Res<()> {
    let cached = needs_auth_cached(sbx)?;
    ensure(
        cached.is_empty(),
        format!("{cached:?} cached `needs auth` for the stopped server"),
    )
}

/// A missed stop cycle's cache (SPA-646, the v0 gap the owner accepted on #418): leaves
/// `cc_loop.py`'s marker in each stopped container, so the next boot removes the cache before
/// its first run. `docker cp` writes into a stopped container; an exec could not.
pub(super) fn forget_needs_auth(containers: &[String]) -> Res<()> {
    let marker = std::env::temp_dir().join(format!("fort-e2e-forget-{}", std::process::id()));
    std::fs::write(&marker, b"SPA-646\n").map_err(|e| format!("the forget marker: {e}"))?;
    let src = marker.to_string_lossy().into_owned();
    let copied = containers.iter().try_for_each(|c| {
        let dst = format!("{c}:/tmp/cc-loop/forget-needs-auth");
        crate::util::checked("docker", &["cp", &src, &dst]).map(drop)
    });
    let _ = std::fs::remove_file(&marker);
    copied
}
