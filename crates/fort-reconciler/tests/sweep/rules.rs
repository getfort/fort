//! What every case keeps, over the whole cross-product.

use fort_core::runtime::SandboxPhase as P;
use fort_reconciler::plan::AgentPlan;
use fort_reconciler::state::transition_allowed;
use fort_store::types::{AgentStatus as S, RestartMode};

use super::{Case, EXTRAS, Extra, REQUESTS, SEEN, STATUSES, Seen, has, outcome, run};

fn every_case() -> impl Iterator<Item = Case> {
    STATUSES.into_iter().flat_map(|status| {
        SEEN.into_iter().flat_map(move |seen| {
            [false, true].into_iter().flat_map(move |stop| {
                REQUESTS.into_iter().flat_map(move |request| {
                    EXTRAS.into_iter().flat_map(move |extra| {
                        [(false, false), (false, true), (true, false), (true, true)].map(
                            move |(late, newer)| Case {
                                status,
                                seen,
                                stop,
                                request,
                                late,
                                newer,
                                extra,
                            },
                        )
                    })
                })
            })
        })
    })
}

fn next(p: &AgentPlan) -> Option<S> {
    p.next.as_ref().map(|x| x.status)
}

/// The phases a stop must reach: the sandbox runs, or is starting.
fn runs(c: Case) -> bool {
    matches!(
        c.seen,
        Seen::Phase(P::Ready | P::Starting | P::Provisioning) | Seen::External
    )
}

/// Inputs that change which rows apply; the rules about completions, requests and exits hold
/// for the plain ones (the others have their own rows: removal, waits, caps).
fn plain(c: Case) -> bool {
    matches!(c.extra, Extra::None | Extra::DepsNotReady | Extra::Backoff)
}

/// Stops win: nothing starts or is created, a running sandbox is stopped, and nothing moves
/// back to a live status (RTM-009, STP-008). Nothing is started or stopped on a sandbox that is
/// not there, and a create needs none mapped and no create in flight (RTM-008).
fn stops_and_incarnations(c: Case, p: &AgentPlan) {
    let ungoverned = c.seen == Seen::External && c.extra != Extra::GovernanceUnknown;
    if c.stop || ungoverned {
        assert!(
            !has(p, "Start") && !has(p, "CreateAgent"),
            "{c:?}: {}",
            outcome(p)
        );
        assert!(
            !matches!(next(p), Some(S::Running | S::Restarting | S::Updating)),
            "{c:?}: {}",
            outcome(p)
        );
        if runs(c) {
            assert!(has(p, "Stop"), "{c:?}: the stop applies: {}", outcome(p));
        }
    }
    if has(p, "CreateAgent") {
        let idle = c.seen == Seen::Absent && c.extra != Extra::OpenOp;
        assert!(idle && !has(p, "Delete"), "{c:?}");
        assert_ne!(
            c.extra,
            Extra::Backoff,
            "{c:?}: a create waits for its backoff"
        );
    }
    // Missing with readiness unknown is not confirmed gone: a stop is the safe side.
    let gone = c.seen == Seen::Missing && c.extra != Extra::ReadinessUnknown;
    if gone || c.seen == Seen::Absent {
        assert!(!has(p, "Start") && !has(p, "Stop"), "{c:?}: {}", outcome(p));
    }
}

/// A finished workload is not run again unless a restart or a newer deployment asks for it.
fn completion_is_final(c: Case, p: &AgentPlan) {
    let leftover = matches!(c.status, S::Pending | S::Deleting);
    let finished = c.seen == Seen::Phase(P::Completed);
    if !finished || c.request.is_some() || c.newer || leftover || !plain(c) {
        return;
    }
    for k in ["Start", "Stop", "Delete", "CreateAgent"] {
        assert!(!has(p, k), "{c:?}: {}", outcome(p));
    }
    let to = next(p);
    assert!(
        to.is_none_or(|s| s == S::Completed || s == c.status),
        "{c:?}"
    );
}

/// A restart request is consumed only by what satisfies it (a restart for `IN_PLACE`, a
/// replacement, or the fresh sandbox of a create), and is never left pending at `completed`,
/// where only a new `RestartAgent` is seen.
fn requests_are_kept(c: Case, p: &AgentPlan) {
    let consumed = p.next.as_ref().is_some_and(|x| x.restart_consumed);
    if consumed {
        let replaced = has(p, "Delete") || has(p, "CreateAgent") || next(p) == Some(S::Pending);
        let restarted = has(p, "Start") && c.request == Some(RestartMode::InPlace);
        let fresh = c.status == S::Creating;
        assert!(replaced || restarted || fresh, "{c:?}: {}", outcome(p));
    }
    if c.request.is_some() && next(p) == Some(S::Completed) {
        assert!(
            c.status == S::Creating && consumed,
            "{c:?}: the request is dropped"
        );
    }
}

/// A newer deployment is never ended at `completed` or `failed`: once its stop is released, an
/// agent whose old workload finished, or exited non-zero, redeploys (row 13), as from `running`.
fn newer_deployments_run(c: Case, p: &AgentPlan) {
    let exit = matches!(c.extra, Extra::ExitNonZero | Extra::NeverExitNonZero);
    if !c.newer || c.stop || c.seen == Seen::External || !(plain(c) || exit) {
        return;
    }
    assert_ne!(
        next(p),
        Some(S::Completed),
        "{c:?}: the newer deployment is dropped"
    );
    let finishes = matches!(
        c.status,
        S::Creating | S::Running | S::Updating | S::Restarting | S::Stopping | S::Stopped
    );
    let ended = c.seen == Seen::Phase(P::Completed)
        || (c.extra == Extra::NeverExitNonZero && c.seen == Seen::Phase(P::Error));
    if finishes && ended {
        assert!(has(p, "redeploy_requested"), "{c:?}: {}", outcome(p));
    }
}

/// A stop that already went out is not sent again every pass for a sandbox that does not run
/// (row 23 is for Ready/Starting only; RTM-002).
fn stops_are_not_repeated(c: Case, p: &AgentPlan) {
    let settled = matches!(c.status, S::Stopping | S::Stopped);
    let quiet = matches!(c.seen, Seen::Phase(P::Error | P::Unknown | P::Stopped));
    let repeats = next(p).is_none_or(|s| s == c.status);
    if c.stop && settled && quiet && repeats {
        assert!(!has(p, "Stop"), "{c:?}: {}", outcome(p));
    }
}

/// Caps and gates: a crash-looping sandbox ends `crashed` from any live status or `failed`
/// (row 16, RTM-015); a rejected admission is never Stop/Started (row 18a); a `RestartAgent`
/// moves `crashed`, `failed` and `completed` to `pending` (row 26).
fn caps_and_gates(c: Case, p: &AgentPlan) {
    if c.stop || c.seen == Seen::External || c.newer {
        return;
    }
    let looping = c.extra == Extra::CrashLoop && matches!(c.seen, Seen::Phase(_));
    let capped = matches!(
        c.status,
        S::Running | S::Restarting | S::Creating | S::Failed
    );
    if looping && capped && c.request.is_none() {
        assert_eq!(next(p), Some(S::Crashed), "{c:?}: {}", outcome(p));
    }
    if c.extra == Extra::AdmissionRejected && c.seen == Seen::Phase(P::Provisioning) {
        assert!(!has(p, "Start"), "{c:?}: {}", outcome(p));
    }
    let gated = matches!(c.status, S::Crashed | S::Failed | S::Completed);
    if gated && c.request.is_some() && c.extra == Extra::None {
        assert_eq!(next(p), Some(S::Pending), "{c:?}: {}", outcome(p));
    }
}

/// A non-zero exit is a failure, never replaced: reported `Completed` under any policy, or
/// `Error` under `restart: never` (owner decisions on #106).
fn exits_fail(c: Case, p: &AgentPlan) {
    if c.stop || c.seen == Seen::External || c.newer || c.request.is_some() {
        return;
    }
    let exited = match c.extra {
        Extra::ExitNonZero => c.seen == Seen::Phase(P::Completed),
        Extra::NeverExitNonZero => matches!(c.seen, Seen::Phase(P::Completed | P::Error)),
        _ => false,
    };
    let watched = matches!(
        c.status,
        S::Creating | S::Running | S::Updating | S::Restarting | S::Stopping | S::Stopped
    );
    if exited && watched {
        assert_eq!(next(p), Some(S::Failed), "{c:?}: {}", outcome(p));
        for k in ["Delete", "CreateAgent", "Start"] {
            assert!(!has(p, k), "{c:?}: {}", outcome(p));
        }
    }
}

/// A failed workload stays failed, whatever the runtime then shows: only a `RestartAgent` takes
/// it out (row 26; owner decision on #106).
fn failed_exits_stay_failed(c: Case, p: &AgentPlan) {
    let exited = matches!(c.extra, Extra::ExitNonZero | Extra::NeverExitNonZero);
    if c.status != S::Failed || !exited || c.request.is_some() {
        return;
    }
    for k in ["CreateAgent", "Start"] {
        assert!(!has(p, k), "{c:?}: {}", outcome(p));
    }
}

#[test]
fn state_sweep_rules() {
    let mut n = 0;
    for c in every_case() {
        n += 1;
        let p = run(c);
        if let Some(to) = next(&p) {
            assert!(transition_allowed(c.status, to), "{c:?}: {}", outcome(&p));
        }
        stops_and_incarnations(c, &p);
        completion_is_final(c, &p);
        requests_are_kept(c, &p);
        newer_deployments_run(c, &p);
        stops_are_not_repeated(c, &p);
        caps_and_gates(c, &p);
        exits_fail(c, &p);
        failed_exits_stay_failed(c, &p);
    }
    assert_eq!(n, 11 * 12 * 2 * 3 * 14 * 4);
}
