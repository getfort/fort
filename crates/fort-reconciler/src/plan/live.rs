//! Rows 10–18a (17d included) and 28: a live agent (`running`, `updating`, `restarting`). Generation never
//! changes here except through row 13's delete-then-create (R10, RTM-013, RTM-015).

use std::time::Duration;

use fort_core::policy_ir::RestartPolicy;
use fort_core::runtime::{PolicyLoadStatus, PolicyObservation, SandboxPhase};
use fort_store::types::{AgentStatus as S, RestartMode};

use super::agent::Ctx;
use super::{Action, AgentPlan, Next, failure};

/// The condition row 17b waits on (M0 finding 12).
const CONFIGURATION_READY: &str = "ConfigurationReady";
const CONFIGURATION_PENDING: &str = "ConfigurationPending";
/// Row 17a's reason after a gateway crash (M0 L-A8).
const START_FAILED: &str = "StartFailed";
/// Row 18a: the adapter reports a sticky admission rejection as this condition (M0 L-A9).
const CONFIGURATION_ADMISSION: &str = "ConfigurationAdmission";
const REJECTED: &str = "Rejected";
/// The annotations an `UpdateConfig` carries and the revision keeps as provenance (§3.12.1).
const INTENT_HASH_ANNOTATION: &str = "fort.io/intent-hash";
const BUNDLE_HASH_ANNOTATION: &str = "fort.io/bundle-hash";

/// `sha256:<hex>`, as the annotations carry a hash.
fn sha256_annotation(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let hex = bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    });
    format!("sha256:{hex}")
}

/// The revision was stored by an update for the agent's current intent from its current
/// bundle: the bundle its middleware entry carries, which the recorded row must name (POL-006).
fn revision_is_ours(c: &Ctx<'_>, pol: &PolicyObservation) -> bool {
    let r = c.r();
    pol.provenance.get(INTENT_HASH_ANNOTATION) == Some(&sha256_annotation(&r.hashes.intent_hash))
        && pol.provenance.get(BUNDLE_HASH_ANNOTATION)
            == Some(&sha256_annotation(r.bundle_hash.as_bytes()))
}

/// OpenShell resets its restart backoff once the process ran this long (design/06 §3.7): a
/// restart after it starts a new streak of consecutive restarts (RTM-015).
const STABLE_RUN: Duration = Duration::from_secs(10);

/// The reasons a live sandbox's row can carry while its streak is tracked: `running`'s,
/// `updating`'s, and a `failed` agent's whose last-known-good sandbox keeps running (row 12).
const KEPT_REASONS: [&str; 6] = [
    "",
    "policy_update",
    POLICY_RETRY_1,
    POLICY_RETRY_2,
    "policy_update_failed",
    "deploy_failed",
];

/// Rows 17a/17b's reason: the one restart after a gateway outage was made.
pub(super) const RESTART_AFTER_GATEWAY: &str = "restart_after_gateway";
/// Row 12: a failed policy load is retried twice, then `failed`. The attempt is kept in the
/// reason, apart from `failure_count`, which counts sandbox failures (§3.7).
const POLICY_RETRY_1: &str = "policy_update_retry_1";
const POLICY_RETRY_2: &str = "policy_update_retry_2";

pub(super) fn plan(c: &Ctx<'_>) -> AgentPlan {
    let st = c.r().status;
    if let Some(p) = recreate(c) {
        return p;
    }
    // A failed, rejected or vanished sandbox is handled first: row 18a never Stop/Starts, and a
    // replacement satisfies an IN_PLACE request too.
    if let Some(p) = sandbox_trouble(c) {
        return p;
    }
    if st == S::Running
        && let Some(p) = in_place_restart(c)
    {
        return p;
    }
    match st {
        S::Running => running(c),
        S::Updating => updating(c),
        _ => restarting(c),
    }
}

fn condition(c: &Ctx<'_>, kind: &str, reason: &str) -> bool {
    let conds = c.o.runtime.iter().flat_map(|s| &s.conditions);
    conds
        .into_iter()
        .any(|x| x.kind == kind && x.reason == reason)
}

/// A `RestartAgent(RECREATE)` is pending.
pub(super) fn recreate_asked(c: &Ctx<'_>) -> bool {
    c.d.restart
        .as_ref()
        .is_some_and(|r| r.mode == RestartMode::Recreate)
}

/// A newer deployment than the sandbox runs: a static change, or image or provider drift.
pub(super) fn superseded(c: &Ctx<'_>) -> bool {
    let (Some(sbx), Some(intent)) = (c.o.sandbox.as_ref(), c.d.intent.as_ref()) else {
        return false;
    };
    let static_changed = sbx.hashes.static_hash != c.r().hashes.static_hash;
    // The digest after the reference's last `@sha256:`, compared whole: a repository or tag
    // that happens to contain the desired digest is no match.
    let image_drift = c.o.runtime.as_ref().is_some_and(|rt| {
        let want = intent.image.digest().to_string();
        !rt.image.is_empty()
            && rt
                .image
                .rsplit_once("@sha256:")
                .is_none_or(|(_, seen)| !seen.eq_ignore_ascii_case(&want))
    });
    let provider_drift = c.o.runtime.as_ref().is_some_and(|rt| {
        let mut seen: Vec<&str> = rt.providers.iter().map(String::as_str).collect();
        seen.sort_unstable();
        seen != intent
            .providers
            .iter()
            .map(fort_core::policy_ir::ProviderName::as_str)
            .collect::<Vec<_>>()
    });
    static_changed || image_drift || provider_drift
}

/// Row 13: a newer deployment ([`superseded`]) or `RestartAgent(RECREATE)`.
pub(super) fn recreate(c: &Ctx<'_>) -> Option<AgentPlan> {
    c.d.intent.as_ref()?;
    c.o.sandbox.as_ref()?;
    let asked = recreate_asked(c);
    if !(superseded(c) || asked) {
        return None;
    }
    let mut actions = vec![Action::ledger("redeploy_requested")];
    if c.up() {
        actions.push(Action::Stop);
    }
    actions.push(Action::Delete);
    let mut next = c.to(S::Deleting, "redeploy");
    next.restart_consumed = asked;
    next.next_attempt_at = None; // not a failure: no backoff
    Some(c.plan(next, actions))
}

/// Row 28: `RestartAgent(IN_PLACE)`; not while the gateway's extension auth is degraded.
fn in_place_restart(c: &Ctx<'_>) -> Option<AgentPlan> {
    let asked =
        c.d.restart
            .as_ref()
            .is_some_and(|r| r.mode == RestartMode::InPlace);
    // A sandbox that is gone is replaced by row 18, which satisfies the request.
    if !asked || c.o.extension_auth.degraded || c.o.runtime.is_none() {
        return None;
    }
    let mut next = c.restarting("restart_requested");
    next.restart_consumed = true;
    Some(c.plan(next, vec![Action::Stop, Action::Start]))
}

/// Row 16 (RTM-015): the sandbox reached the crash-loop limit of consecutive restarts, whether
/// it was ever ready or is still being created. `last_restart_count` holds the runtime's count
/// when the sandbox last ran stably ([`STABLE_RUN`]), so only restarts since then count.
pub(super) fn crash_loop(c: &Ctx<'_>) -> Option<AgentPlan> {
    let rt = c.o.runtime.as_ref()?;
    let streak = rt.restart_count.saturating_sub(c.r().last_restart_count);
    if streak < c.cfg.crash_loop_limit {
        return None;
    }
    let mut next = c.to(S::Crashed, "crash_loop");
    next.last_restart_count = rt.restart_count;
    let actions = vec![Action::ledger("agent_crash_loop"), Action::Stop];
    Some(c.plan(next, actions))
}

/// Rows 16, 17a, 17b, 17d, 18a, 18: the sandbox crash-loops, failed, vanished or was rejected.
fn sandbox_trouble(c: &Ctx<'_>) -> Option<AgentPlan> {
    if let Some(p) = crash_loop(c) {
        return Some(p);
    }
    let rt = c.o.runtime.as_ref();
    if let Some(p) = admission_rejected(c) {
        return Some(p);
    }
    if c.phase() == Some(SandboxPhase::Error) {
        if condition(c, CONFIGURATION_READY, CONFIGURATION_PENDING)
            && let Some(p) = row_17b(c)
        {
            return Some(p);
        }
        let after_gateway = c.o.gateway.reconnected_at.is_some_and(|at| {
            c.now
                .duration_since(at)
                .is_some_and(|d| d <= c.cfg.gateway_restart_window)
        });
        let start_failed =
            rt.is_some_and(|s| s.conditions.iter().any(|x| x.reason == START_FAILED));
        // The window decides whether to start the one attempt; once started, the attempt gets
        // its full `ready_timeout` even if the window closes meanwhile.
        let attempted = c.r().status_reason == RESTART_AFTER_GATEWAY;
        if attempted || (start_failed && after_gateway) {
            return Some(restart_after_gateway(c, GATEWAY_RESTART));
        }
        if let Some(p) = super::supervisor::row_17d(c) {
            return Some(p);
        }
    }
    let gone = c.o.runtime.is_none();
    (gone || c.phase() == Some(SandboxPhase::Error)).then(|| lost_or_exited(c))
}

/// The workload exited non-zero: a failure (owner decision on #106). Reported as `Completed`
/// with an exit code under any policy, or as `Error` with one under `restart: never`, which
/// Fort honours by not recreating it; under `on_failure` and `always` OpenShell restarts it in
/// place (row 14), and an `Error` stays a sandbox failure (row 18).
pub(super) fn exited_with_error(c: &Ctx<'_>) -> bool {
    let Some(rt) = c.o.runtime.as_ref() else {
        return false;
    };
    let never =
        c.d.intent
            .as_ref()
            .is_some_and(|i| i.restart == RestartPolicy::Never);
    let failed_exit = rt.exit_code.is_some_and(|e| e != 0);
    failed_exit
        && (rt.phase == SandboxPhase::Completed || (rt.phase == SandboxPhase::Error && never))
}

/// `failed`, not recreated: the exit is recorded with its code, and the agent waits for an
/// apply or `RestartAgent` (row 26).
pub(super) fn exit_failed(c: &Ctx<'_>, mut actions: Vec<Action>) -> AgentPlan {
    let code =
        c.o.runtime
            .as_ref()
            .and_then(|r| r.exit_code)
            .map_or_else(String::new, |e| e.to_string());
    actions.push(Action::ledger_with(
        "agent_completed",
        &[("exit_code", code)],
    ));
    let mut next = c.to(S::Failed, "exited_with_error");
    next.next_attempt_at = None;
    c.plan(next, actions)
}

/// Row 18, unless the workload exited non-zero under `restart: never`.
pub(super) fn lost_or_exited(c: &Ctx<'_>) -> AgentPlan {
    if exited_with_error(c) {
        exit_failed(c, vec![])
    } else {
        lost(c)
    }
}

/// Row 18a: a sandbox stuck `Provisioning` with a sticky admission rejection is deleted and
/// recreated (never Stop/Start, M0 L-A9), from `creating` as from a live state.
/// Counted as a failure (§3.7), so a rejection that persists ends in `crashed`.
pub(super) fn admission_rejected(c: &Ctx<'_>) -> Option<AgentPlan> {
    let stuck = c.phase() == Some(SandboxPhase::Provisioning)
        && condition(c, CONFIGURATION_ADMISSION, REJECTED);
    stuck.then(|| {
        let reason = [("reason", "admission_rejected".to_owned())];
        let lost = Action::ledger_with("sandbox_lost", &reason);
        let f = failure::record(c.r(), c.now, c.cfg);
        let status = if f.crashed { S::Crashed } else { S::Deleting };
        let mut next = c.to(status, "admission_rejected");
        next.failure_count = f.count;
        next.failure_window_start = f.window_start;
        next.next_attempt_at = f.retry_at;
        c.plan(next, vec![lost, Action::Delete])
    })
}

/// Row 17b, only within an outage of the gateway's extension auth: hold while degraded; after
/// the exit (confirmed, or quiet once held for an hour) Stop+Start once per sandbox per outage;
/// a sandbox still in error `ready_timeout` after the exit falls through to row 18 (`None`), as
/// does one outside any outage.
fn row_17b(c: &Ctx<'_>) -> Option<AgentPlan> {
    let auth = &c.o.extension_auth;
    if auth.degraded {
        return Some(AgentPlan::default());
    }
    let exit = auth.exit?;
    let since_exit = c.now.duration_since(exit.at).unwrap_or_default();
    if auth.restarted_this_outage {
        // From the restart attempt (its deadline), not from the exit.
        let expired = if c.r().status_reason == RESTART_AFTER_GATEWAY {
            c.attempt_expired()
        } else {
            since_exit > c.cfg.ready_timeout
        };
        return (!expired).then(AgentPlan::default);
    }
    let held_an_hour = auth.held_since.is_some_and(|h| {
        c.now
            .duration_since(h)
            .is_some_and(|d| d >= c.cfg.quiet_exit_after)
    });
    if exit.confirmed || held_an_hour {
        Some(restart_after_gateway(c, EXTENSION_AUTH))
    } else {
        Some(AgentPlan::default())
    }
}

/// `sandbox_restart_after_gateway`'s cause, by the row that chose it: 17a's gateway restart,
/// 17b's end of an extension-auth outage, or 17d's supervisor exit (`supervisor.rs`; never
/// inferred from older state).
const GATEWAY_RESTART: &str = "gateway_restart";
const EXTENSION_AUTH: &str = "gateway_extension_auth";

/// Rows 17a/17b: Stop then Start, same sandbox and generation, not counted as a recreate.
fn restart_after_gateway(c: &Ctx<'_>, cause: &'static str) -> AgentPlan {
    if c.o.extension_auth.degraded {
        return AgentPlan::default();
    }
    // One attempt: then wait until its deadline (`ready_timeout`), then row 18.
    if c.r().status_reason == RESTART_AFTER_GATEWAY {
        return if c.attempt_expired() {
            lost(c)
        } else {
            AgentPlan::default()
        };
    }
    let actions = vec![
        Action::ledger_with(
            "sandbox_restart_after_gateway",
            &[("cause", cause.to_owned())],
        ),
        Action::Stop,
        Action::Start,
    ];
    c.plan(c.restarting(RESTART_AFTER_GATEWAY), actions)
}

/// Row 18: the sandbox failed or is gone; end it and retry with backoff, or `crashed`. The
/// replacement satisfies any pending restart request.
pub(super) fn lost(c: &Ctx<'_>) -> AgentPlan {
    let f = failure::record(c.r(), c.now, c.cfg);
    let mut next = c.to(
        if f.crashed { S::Crashed } else { S::Pending },
        "sandbox_lost",
    );
    next.failure_count = f.count;
    next.failure_window_start = f.window_start;
    next.next_attempt_at = f.retry_at;
    next.restart_consumed = c.d.restart.is_some();
    c.plan(next, vec![Action::ledger("sandbox_lost"), Action::Delete])
}

/// Row 17 from any state, unless a newer deployment or a restart is pending: the exit never
/// drops either (rows 13, 28 as from `running`); an `IN_PLACE` request waits out a degraded
/// gateway extension auth rather than end at `completed`.
pub(super) fn completed_or_restart(c: &Ctx<'_>) -> AgentPlan {
    let in_place =
        c.d.restart
            .as_ref()
            .is_some_and(|r| r.mode == RestartMode::InPlace);
    recreate(c)
        .or_else(|| in_place_restart(c))
        .unwrap_or_else(|| {
            if in_place && c.o.extension_auth.degraded {
                AgentPlan::default()
            } else {
                completed(c)
            }
        })
}

/// Row 17: the workload exited successfully (exit 0); a non-zero exit is a failure.
pub(super) fn completed(c: &Ctx<'_>) -> AgentPlan {
    if exited_with_error(c) {
        return exit_failed(c, vec![]);
    }
    c.plan(
        c.to(S::Completed, "completed"),
        vec![Action::ledger("agent_completed")],
    )
}

/// A live sandbox that is not running, with no stop: stopped out of band (a host or Docker
/// restart, a stop while ungoverned) it is started again (as row 21); stopping, provisioning or
/// starting it gets a restart attempt's deadline (row 15, then 18). Unknown is held: no
/// observation is no reason to replace a sandbox.
fn not_running(c: &Ctx<'_>) -> Option<AgentPlan> {
    match c.phase()? {
        SandboxPhase::Stopped if c.o.extension_auth.degraded => Some(AgentPlan::default()),
        SandboxPhase::Stopped => {
            let actions = vec![Action::ledger("agent_start_requested"), Action::Start];
            Some(c.plan(c.restarting("start_requested"), actions))
        }
        SandboxPhase::Stopping | SandboxPhase::Provisioning | SandboxPhase::Starting => {
            Some(c.plan(c.restarting("not_ready"), vec![]))
        }
        _ => None,
    }
}

/// Rows 17, 10, 14.
fn running(c: &Ctx<'_>) -> AgentPlan {
    let (Some(rt), Some(sbx)) = (c.o.runtime.as_ref(), c.o.sandbox.as_ref()) else {
        return AgentPlan::default();
    };
    // An exited workload takes no policy update (row 17 before row 10).
    if rt.phase == SandboxPhase::Completed {
        return completed_or_restart(c);
    }
    if sbx.hashes.network_hash != c.r().hashes.network_hash {
        let update = Action::UpdatePolicy {
            expected_resource_version: rt.resource_version,
        };
        let actions = vec![Action::ledger("policy_update_requested"), update];
        return c.plan(update_requested(c), actions);
    }
    if rt.phase == SandboxPhase::Starting && rt.restart_count > c.r().last_restart_count {
        // The streak's base stays until the sandbox runs stably again (row 16 counts from it).
        let mut next = c.restarting("restarted");
        next.stable_restart_count = None;
        next.stable_since = None;
        let detail = [
            ("restart_count", rt.restart_count.to_string()),
            (
                "exit_code",
                rt.exit_code.map_or_else(String::new, |e| e.to_string()),
            ),
        ];
        return c.plan(next, vec![Action::ledger_with("agent_restarted", &detail)]);
    }
    if let Some(p) = streak_reset(c) {
        return p;
    }
    not_running(c).unwrap_or_default()
}

/// The end of a crash-loop streak (RTM-015 counts consecutive restarts): a restart count past
/// the base, first seen Ready, is written as `stable_restart_count` with `stable_since`; once
/// that same count has stayed Ready for [`STABLE_RUN`] from then, it becomes the base. A
/// different count starts the wait again, so a restart never seen in Starting cannot end a
/// streak, and the wait's own time is untouched by other writes to the row. For a live sandbox
/// with nothing else to do: `running`, `updating`, and a `failed` agent's last-known-good one.
/// `None` while waiting.
pub(super) fn streak_reset(c: &Ctx<'_>) -> Option<AgentPlan> {
    let rt = c.o.runtime.as_ref()?;
    let rc = rt.restart_count;
    if rt.phase != SandboxPhase::Ready || rc <= c.r().last_restart_count {
        return None;
    }
    let reason = kept_reason(c)?;
    let mut next = c.to(c.r().status, reason);
    let since = c
        .r()
        .stable_since
        .filter(|_| c.r().stable_restart_count == Some(rc));
    let Some(since) = since else {
        next.stable_restart_count = Some(rc);
        next.stable_since = Some(c.now);
        return Some(c.plan(next, vec![]));
    };
    let waited = c.now.duration_since(since);
    if waited.is_none_or(|d| d < STABLE_RUN) {
        return None;
    }
    next.last_restart_count = rc;
    next.stable_restart_count = None;
    next.stable_since = None;
    Some(c.plan(next, vec![]))
}

/// The row's reason, kept while its streak is tracked; one the planner does not write is never
/// overwritten.
pub(super) fn kept_reason(c: &Ctx<'_>) -> Option<&'static str> {
    KEPT_REASONS.into_iter().find(|k| *k == c.r().status_reason)
}

/// Rows 11, 12.
fn updating(c: &Ctx<'_>) -> AgentPlan {
    // The workload finished before the update loaded: row 17, as from `running`.
    if c.phase() == Some(SandboxPhase::Completed) {
        return completed_or_restart(c);
    }
    if let Some(p) = not_running(c) {
        return p;
    }
    let Some(pol) = c.o.policy.as_ref() else {
        return streak_reset(c).unwrap_or_default();
    };
    // The requested update: newer than the revision recorded on the sandbox row, and stored
    // with our `fort.io/intent-hash` and `fort.io/bundle-hash` annotations as its provenance
    // (design/06 §3.12.1, M0 L-G1). Once it is Loaded it is recorded, which moves the row to
    // the agent's intent hashes and bundle.
    let recorded = c.o.sandbox.as_ref().map_or(0, |s| s.policy_version);
    let ours = revision_is_ours(c, pol);
    let newer = u64::from(pol.latest.version) > recorded;
    let requested = newer && ours;
    let settled = !matches!(pol.latest.status, PolicyLoadStatus::Pending);
    if newer && !ours && settled {
        // A later apply changed the intent or the bundle while an earlier update ran: that
        // update has settled, so request the current policy (its retries start over).
        let rv = c.o.runtime.as_ref().map_or(0, |r| r.resource_version);
        let update = Action::UpdatePolicy {
            expected_resource_version: rv,
        };
        let actions = vec![Action::ledger("policy_update_requested"), update];
        return c.plan(update_requested(c), actions);
    }
    if !newer {
        return nothing_newer(c);
    }
    match &pol.latest.status {
        PolicyLoadStatus::Loaded if requested && pol.active_version == pol.latest.version => {
            let mut next = c.to(S::Running, "");
            next.next_attempt_at = None;
            let record = Action::RecordPolicy {
                version: u64::from(pol.latest.version),
                policy_hash: pol.latest.policy_hash.clone(),
                bundle_hash: c.r().bundle_hash,
                hashes: c.r().hashes,
            };
            c.plan(next, vec![Action::ledger("policy_updated"), record])
        }
        PolicyLoadStatus::Failed { .. } if requested => {
            let reason = match c.r().status_reason.as_str() {
                POLICY_RETRY_1 => POLICY_RETRY_2,
                POLICY_RETRY_2 => {
                    let actions = vec![Action::ledger("policy_update_failed")];
                    return c.plan(c.to(S::Failed, "policy_update_failed"), actions);
                }
                _ => POLICY_RETRY_1,
            };
            let next = c.to(S::Updating, reason);
            let rv = c.o.runtime.as_ref().map_or(0, |r| r.resource_version);
            let update = Action::UpdatePolicy {
                expected_resource_version: rv,
            };
            c.plan(next, vec![update])
        }
        // The update is in flight: the sandbox runs meanwhile (RTM-015 still counts).
        _ => streak_reset(c).unwrap_or_default(),
    }
}

/// Into `updating` with the request's deadline (`ready_timeout`): an update that never shows
/// up as a revision is asked for again then.
fn update_requested(c: &Ctx<'_>) -> Next {
    let mut next = c.to(S::Updating, "policy_update");
    next.next_attempt_at = Some(c.now.saturating_add(c.cfg.ready_timeout));
    next
}

/// `updating` with no revision past the recorded one: nothing is left to update when the
/// sandbox already has the desired network policy (an apply reverted the change), so back to
/// `running`; otherwise the update never landed, and is asked for again after its deadline.
fn nothing_newer(c: &Ctx<'_>) -> AgentPlan {
    let current =
        c.o.sandbox
            .as_ref()
            .is_some_and(|s| s.hashes.network_hash == c.r().hashes.network_hash);
    if current {
        let mut next = c.to(S::Running, "");
        next.next_attempt_at = None;
        return c.plan(next, vec![]);
    }
    if !c.attempt_expired() {
        return streak_reset(c).unwrap_or_default();
    }
    let rv = c.o.runtime.as_ref().map_or(0, |r| r.resource_version);
    let update = Action::UpdatePolicy {
        expected_resource_version: rv,
    };
    let actions = vec![Action::ledger("policy_update_requested"), update];
    c.plan(update_requested(c), actions)
}

/// Row 15, and its exits: `Ready` → `running`; `Completed` → row 17; any other phase past the
/// attempt's `ready_timeout` → row 18.
fn restarting(c: &Ctx<'_>) -> AgentPlan {
    match c.phase() {
        Some(SandboxPhase::Ready) => {
            let mut next = c.to(S::Running, "");
            next.next_attempt_at = None; // the attempt's deadline is spent
            c.plan(next, vec![])
        }
        Some(SandboxPhase::Completed) => completed_or_restart(c),
        _ if c.attempt_expired() => lost(c),
        _ => AgentPlan::default(),
    }
}
