//! `still_wanted` (SPA-586): which Delete settlement may still send or retry. No contract id.

use fort_core::Generation;
use fort_core::runtime::OpId;
use fort_store::types::{
    AgentRecord, AgentStatus as S, Desired, OpKind, OpState, RuntimeOp, SandboxRecord,
};

use super::still_wanted;
use crate::support::{hashes, record, sandbox_row};

/// A row in `status` at generation 1, its live sandbox (linked at 0), and a Delete of that
/// sandbox issued at 5.
fn world(status: S) -> (RuntimeOp, SandboxRecord, AgentRecord) {
    let row = record(status, 1, hashes(1, 1));
    let sbx = sandbox_row(&row, hashes(1, 1));
    let op = RuntimeOp {
        id: OpId::from_random([9; 16]),
        org_id: row.org_id.clone(),
        kind: OpKind::DeleteSandbox,
        agent_id: Some(sbx.agent_id),
        project_id: Some(row.agent.project_id),
        generation: Some(sbx.generation),
        target: sbx.name.as_str().to_owned(),
        payload_digest: [0; 32],
        state: OpState::Issued,
        attempts: 0,
        last_error: String::new(),
        created_at: crate::support::at(5),
        updated_at: crate::support::at(5),
    };
    (op, sbx, row)
}

/// `world`, with the row's reason set.
fn with_reason(status: S, reason: &str) -> (RuntimeOp, SandboxRecord, AgentRecord) {
    let (op, sbx, mut row) = world(status);
    row.status_reason = reason.to_owned();
    (op, sbx, row)
}

#[test]
fn a_row_that_may_still_want_its_sandbox_keeps_it() {
    // The failed-transition shape: the clean-up was journalled, the row never moved. A live,
    // stopped, last-known-good or crash-looping row keeps its sandbox whatever the old op says.
    let kept = [
        (S::Creating, ""),
        (S::Running, ""),
        (S::Updating, "policy_update"),
        (S::Restarting, "restart_requested"),
        (S::Stopping, "stopped"),
        (S::Stopped, "stopped"),
        (S::Stopped, "runtime_not_governed"),
        (S::Failed, "policy_update_failed"),
        (S::Failed, "deploy_failed"),
        (S::Failed, "drift_stopped"),
        (S::Crashed, "crash_loop"),
        (S::Completed, ""),
        (S::Deleted, ""),
    ];
    for (status, reason) in kept {
        let (op, sbx, row) = with_reason(status, reason);
        assert!(
            !still_wanted(&op, &sbx, &row),
            "{status:?}/{reason} deleted its sandbox"
        );
    }
}

#[test]
fn a_row_a_deleting_plan_wrote_lets_its_sandbox_go() {
    // Positive controls: every status and reason a plan with a Delete writes.
    let deleting = [
        (S::Deleting, "removed"),
        (S::Deleting, "redeploy"),
        (S::Deleting, "replace_leftover"),
        (S::Deleting, "admission_rejected"),
        (S::Pending, "sandbox_lost"),
        (S::Pending, "bind_failed"),
        (S::Pending, "not_ready"),
        (S::Crashed, "sandbox_lost"),
        (S::Crashed, "bind_failed"),
        (S::Crashed, "admission_rejected"),
        (S::Crashed, "not_ready"),
        (S::Stopped, "sandbox_lost"),
    ];
    for (status, reason) in deleting {
        let (op, sbx, row) = with_reason(status, reason);
        assert!(
            still_wanted(&op, &sbx, &row),
            "{status:?}/{reason} kept its sandbox"
        );
    }
    // Removed, or past this generation (a replacement's leftover), whatever the status.
    let (op, sbx, mut row) = world(S::Running);
    row.desired = Desired::Absent;
    assert!(
        still_wanted(&op, &sbx, &row),
        "a removed agent kept its sandbox"
    );
    let (op, sbx, mut row) = world(S::Running);
    row.generation = Generation::new(2).ok();
    assert!(
        still_wanted(&op, &sbx, &row),
        "a superseded sandbox was kept"
    );
    // A row with no generation proves nothing.
    let (op, sbx, mut row) = with_reason(S::Crashed, "bind_failed");
    row.generation = None;
    assert!(!still_wanted(&op, &sbx, &row), "a row with no generation");
}

#[test]
fn a_delete_never_acts_on_a_mapping_it_was_not_issued_for() {
    // Fail closed: even a row that wants its sandbox gone never lets an op reach another one.
    let (op, sbx, row) = with_reason(S::Crashed, "bind_failed");
    assert!(still_wanted(&op, &sbx, &row), "the bound op itself");
    let mut sbx = sbx;
    sbx.created_at = crate::support::at(6);
    assert!(
        !still_wanted(&op, &sbx, &row),
        "a mapping linked after the op"
    );
    let (mut op, sbx, row) = with_reason(S::Crashed, "bind_failed");
    op.generation = Generation::new(2).ok();
    assert!(!still_wanted(&op, &sbx, &row), "another generation's op");
    op.generation = None;
    assert!(!still_wanted(&op, &sbx, &row), "an op with no generation");
}
