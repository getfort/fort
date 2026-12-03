//! The per-agent state machine's edges (design/06 §3.5): which status may follow which. The
//! planner only proposes edges listed here; the property test checks it.

use fort_store::types::AgentStatus as S;

/// Every status, for the property test.
pub const ALL: [S; 12] = [
    S::Pending,
    S::Creating,
    S::Running,
    S::Updating,
    S::Restarting,
    S::Crashed,
    S::Stopping,
    S::Stopped,
    S::Deleting,
    S::Deleted,
    S::Failed,
    S::Completed,
];

/// Whether §3.5 allows `from → to` (staying put is always allowed except from `deleted`).
pub fn transition_allowed(from: S, to: S) -> bool {
    if from == S::Deleted {
        return false;
    }
    if from == to {
        return true;
    }
    // Rows 24/27 with no live sandbox and no open op: nothing to stop or delete, the agent ends.
    if to == S::Deleted {
        return true;
    }
    targets(from).contains(&to)
}

/// The statuses §3.5 lets `from` move to, besides itself and `deleted`.
fn targets(from: S) -> &'static [S] {
    match from {
        // 2–4, pending with a leftover sandbox, 24 (no sandbox: straight to deleted), 29.
        S::Pending => &[
            S::Creating,
            S::Stopped,
            S::Stopping,
            S::Deleting,
            S::Deleted,
        ],
        // 5–9, 17 (finished before Ready was seen), 18a, 19, 24, 29; 20 when a stop finds no
        // sandbox and no create in flight.
        S::Creating => &[
            S::Running,
            S::Completed,
            S::Stopped,
            S::Failed,
            S::Pending,
            S::Crashed,
            S::Deleting,
            S::Stopping,
        ],
        S::Running | S::Updating | S::Restarting | S::Stopping | S::Stopped => live_targets(from),
        // 25.
        S::Deleting => &[S::Pending, S::Deleted],
        // 26, 27; failed keeps its last-known-good sandbox running, so a stop applies (19) and
        // the crash-loop cap too (16).
        S::Failed => &[S::Pending, S::Deleting, S::Deleted, S::Stopping, S::Crashed],
        // 26 (for `completed`, RestartAgent runs it again), 27.
        S::Crashed | S::Completed => &[S::Pending, S::Deleting, S::Deleted],
        S::Deleted => &[],
    }
}

/// The targets of a status with a live sandbox, or one stopped.
fn live_targets(from: S) -> &'static [S] {
    match from {
        // 10, 13, 14, 17, 17a/17b, 18, 18a, 19, 24, 28, 29; 20 when a stop finds the sandbox
        // already stopped or gone (likewise from `updating` and `restarting`); `failed` when the
        // workload exits non-zero (likewise from `restarting` and a released stop).
        S::Running => &[
            S::Failed,
            S::Stopped,
            S::Updating,
            S::Deleting,
            S::Restarting,
            S::Completed,
            S::Pending,
            S::Crashed,
            S::Stopping,
        ],
        // 11, 12, 13, 19, 24, 29, and the sandbox rows 16–18a, which apply during an update too.
        S::Updating => &[
            S::Stopped,
            S::Running,
            S::Completed,
            S::Failed,
            S::Deleting,
            S::Stopping,
            S::Pending,
            S::Crashed,
            S::Restarting,
        ],
        // 15, 16, 17, 18, 18a, 19, 24, 29.
        S::Restarting => &[
            S::Failed,
            S::Stopped,
            S::Running,
            S::Crashed,
            S::Pending,
            S::Deleting,
            S::Stopping,
            S::Completed,
        ],
        // 20, 24, 29 (ungoverned stop ends stopped); released with the sandbox in another
        // phase: running again (15), failed (18) or exited (17).
        S::Stopping => &[
            S::Failed,
            S::Stopped,
            S::Deleting,
            S::Restarting,
            S::Pending,
            S::Crashed,
            S::Completed,
        ],
        // 21, 22, 23, 24 (with or without a sandbox); released with the sandbox failed (18) or
        // exited (17).
        S::Stopped => &[
            S::Failed,
            S::Restarting,
            S::Pending,
            S::Stopping,
            S::Deleting,
            S::Deleted,
            S::Crashed,
            S::Completed,
        ],
        _ => &[],
    }
}

/// `deleted` is absorbing.
pub fn is_terminal(s: S) -> bool {
    s == S::Deleted
}

/// Left only by an apply or `RestartAgent` (row 26).
pub fn operator_gated(s: S) -> bool {
    matches!(s, S::Crashed | S::Failed)
}
