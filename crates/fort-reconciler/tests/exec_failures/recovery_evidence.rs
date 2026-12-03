//! Exact refusal evidence and bounded failure-only context for recovery.
use super::*;
use fort_core::runtime::Runtime as _;

#[tokio::test]
async fn not_found_stop_and_delete_succeed() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime
        .inner
        .fail_next(M::Stop, RuntimeError::NotFound, 1);
    x.runtime
        .inner
        .fail_next(M::Delete, RuntimeError::NotFound, 1);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    x.status_is(&h, a, AgentStatus::Deleted).await;
    let (stop, delete) = (ids(&x, M::Stop)[0], ids(&x, M::Delete)[0]);
    let journal = x.w.deps.ops.stop_journal(stop).await.unwrap().unwrap();
    assert_eq!(journal.op.state, OpState::Failed);
    let settled = journal.settlement.unwrap();
    let actual = fort_store::types::OpOutcome::Failed("not_found".to_owned());
    assert_eq!(settled.outcome, actual);
    assert_eq!(
        settled.basis,
        fort_store::types::StopSettlementBasis::RpcReturned
    );
    assert_eq!(settled.returned, Some(actual));
    assert!(!settled.return_pending);
    assert_eq!(op(&x, delete).await.state, OpState::Succeeded);
    let outcome = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::SandboxDeleted(d) if d.op_id == delete => Some(d.outcome),
            _ => None,
        });
    assert_eq!(outcome, Some(SandboxDeleteOutcome::AlreadyAbsent));
}

/// Synthetic failure context only; never changes the test's setup, order or oracle.
pub(super) async fn start_failure_context(
    x: &ExecWorld,
    agent: fort_core::AgentId,
    sandbox: &fort_core::runtime::SandboxRef,
) -> String {
    let row = x.row(agent).await;
    let phase = x
        .runtime
        .inner
        .get_agent(sandbox)
        .await
        .map(|o| o.map(|o| o.phase));
    let mut ops = Vec::new();
    for id in ids(x, M::Start).into_iter().take(2) {
        let op = op(x, id).await;
        ops.push((
            id,
            op.state,
            op.attempts,
            op.last_error.chars().take(64).collect::<String>(),
        ));
    }
    let mut stops = Vec::new();
    for id in ids(x, M::Stop).into_iter().take(2) {
        let journal = x.w.deps.ops.stop_journal(id).await.unwrap().unwrap();
        stops.push((
            id,
            journal.op.state,
            journal.op.attempts,
            journal.settlement,
        ));
    }
    format!(
        "row={:?}/{:?}/{:?}; physical={phase:?}; Start={ops:?}; Stop={stops:?}",
        row.status, row.desired, row.next_attempt_at
    )
}
