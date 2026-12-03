use super::*;
use fort_store::types::StopJournal;
use support::ledger_fault::LedgerFault;

macro_rules! returned_case {
    ($name:ident, $phase:expr, $absent:expr) => {
        #[tokio::test(start_paused = true)]
        async fn $name() {
            returned_ok($phase, $absent).await;
        }
    };
}
returned_case!(
    stp_006_returned_ok_stopping,
    Some(SandboxPhase::Stopping),
    false
);
returned_case!(
    stp_006_returned_ok_completed,
    Some(SandboxPhase::Completed),
    false
);
returned_case!(stp_006_returned_ok_error, Some(SandboxPhase::Error), false);
returned_case!(
    stp_006_returned_ok_deleting,
    Some(SandboxPhase::Deleting),
    false
);
returned_case!(stp_006_returned_ok_unknown, None, false);
returned_case!(stp_006_returned_ok_absent, None, true);

async fn returned_ok(phase: Option<SandboxPhase>, absent: bool) {
    // contract: STP-006
    // contract: RTM-011
    let (x, rows) = mapped(&["worker"]).await;
    let row = &rows[0];
    let e = actor(&x);
    x.runtime.hold_stop_answers(true);
    x.stop(StopScope::Agent(row.agent_id), 201);
    let (issued, sent) = held_stop(&x).await;
    let before = x.w.deps.ops.stop_journal(sent[0]).await.unwrap().unwrap();
    // waiting means the real FakeRuntime Stop already returned Ok internally.
    set_observation(&x, row, phase, absent);
    x.runtime.hold_stop_answers(false);
    let settled = until(|| clean(&e)).await;
    let after = x.w.deps.ops.stop_journal(sent[0]).await.unwrap().unwrap();
    let false_events = stopped(&x, row);
    let calls = ids(&x, M::Stop);
    drain(&x).await; // Drain even when OLD never settles.
    assert!(issued && settled, "actual Ok must settle for {phase:?}");
    assert_eq!(calls, sent, "settlement must not issue another raw Stop");
    assert_eq!(sent.len(), 1);
    assert_returned_journal(after, &before);
    assert_eq!(
        false_events, 0,
        "only exact fresh Stopped permits AgentStopped"
    );
}

fn assert_returned_journal(after: StopJournal, before: &StopJournal) {
    assert_eq!(after.context, before.context);
    assert_eq!(after.op.state, OpState::Succeeded);
    let result = after.settlement.unwrap();
    assert_eq!(result.basis, StopSettlementBasis::RpcReturned);
    assert_eq!(result.outcome, fort_store::types::OpOutcome::Succeeded);
    assert_eq!(
        result.returned,
        Some(fort_store::types::OpOutcome::Succeeded)
    );
}

async fn held_stop(x: &ExecWorld) -> (bool, Vec<OpId>) {
    let issued = until(|| x.runtime.waiting(M::Stop) == 1).await;
    let sent = ids(x, M::Stop);
    if !issued || sent.len() != 1 {
        drain(x).await;
        panic!("positive control: exactly one actual Stop must reach its response barrier");
    }
    (issued, sent)
}

fn set_observation(x: &ExecWorld, row: &SandboxRecord, phase: Option<SandboxPhase>, absent: bool) {
    if absent {
        x.runtime.inner.oob_delete(&sref(row)).unwrap();
    } else if let Some(phase) = phase {
        x.runtime
            .inner
            .script_phases(&sref(row), vec![(phase, 1)])
            .unwrap();
        x.runtime.inner.tick();
    } else {
        x.runtime
            .inner
            .fail_next(M::GetAgent, support::faults::unavailable(), u32::MAX);
    }
}

#[tokio::test(start_paused = true)]
async fn stp_006_classified_stopped_append_keeps_original_record() {
    // contract: STP-006
    // contract: RTM-011
    let (mut x, rows) = mapped(&["worker"]).await;
    // Restart once more so the actor owns this selectively failing ledger.
    drain(&x).await;
    x.w.deps.cancel = tokio_util::sync::CancellationToken::new();
    x.w.deps.tasks = tokio_util::task::TaskTracker::new();
    x.w.deps.control = RestrictionControl::new(x.w.deps.cancel.clone());
    x.w.deps.runtime = x.w.deps.control.wrap_runtime(x.runtime.clone());
    x.w.deps.status = crate::RuntimeStatus::new(x.w.deps.clock.clone(), x.w.deps.control.clone());
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "agent_stopped"));
    ledger.fail(true);
    x.w.deps.ledger = ledger.clone();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = actor(&x);
    x.stop(StopScope::Agent(rows[0].agent_id), 202);
    let classified = until(|| !ledger.attempts().is_empty()).await;
    let pending = !clean(&e) && stopped(&x, &rows[0]) == 0;
    x.runtime
        .inner
        .script_phases(&sref(&rows[0]), vec![(SandboxPhase::Completed, 1)])
        .unwrap();
    x.runtime.inner.tick();
    x.advance(Duration::from_secs(7));
    ticks(15).await; // Require an actual failed append retry at the changed wall time.
    ledger.fail(false);
    let settled = until(|| clean(&e)).await;
    let records = ledger.attempts();
    let count = stopped(&x, &rows[0]);
    let calls = ids(&x, M::Stop);
    drain(&x).await;
    assert!(classified && pending && settled);
    assert!(records.len() >= 2);
    assert!(
        records.iter().all(|r| r == &records[0]),
        "freeze identity, payload and fact time"
    );
    assert_eq!(count, 1);
    assert_eq!(calls.len(), 1);
}
