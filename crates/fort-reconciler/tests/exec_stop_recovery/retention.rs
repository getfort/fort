//! Original Stop evidence survives a fresh independent restrictive write.
use super::*;
use fort_store::types::{
    OpOutcome, RestrictionStopCause, StopJournal, StopOwner, StopSettlementBasis,
};

#[tokio::test]
async fn rtm_006_old_stop_op_replaced_without_a_read() {
    // contract: RTM-006
    // A fresh Stop does not wait for reads or discard the original call's genuine answer.
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.runtime.inner.fail_next(M::Stop, unavailable(), 1);
    crash_loop(&x, &h, a).await;
    within(FIVE_S, "the Stop", async || ids(&x, M::Stop).len() == 1).await;
    let first = ids(&x, M::Stop)[0];
    let original = retained_unavailable(&x, first).await;
    x.runtime.block(M::GetAgent, None);
    let reads = x
        .runtime
        .inner
        .calls()
        .methods()
        .iter()
        .filter(|m| **m == M::GetAgent)
        .count();
    let switch = x.stop(StopScope::Agent(a), 1);
    tokio::time::timeout(FIVE_S, async {
        x.held(M::GetAgent, 1).await;
        within(FIVE_S, "the fresh Stop", async || {
            ids(&x, M::Stop).len() == 2
        })
        .await;
    })
    .await
    .unwrap();
    let stops = ids(&x, M::Stop);
    assert_blind_replacement(&x, &stops, first, reads, &original, switch).await;
    x.runtime.release(M::GetAgent, None);
    within(FIVE_S, "the original row is observed stopped", async || {
        x.w.deps
            .ops
            .stop_journal(first)
            .await
            .unwrap()
            .is_some_and(|j| {
                j.op.state == OpState::Succeeded
                    && j.context == original.context
                    && j.settlement.is_some_and(|s| {
                        matches!(s.basis, StopSettlementBasis::ObservedStopped { .. })
                            && s.returned == original.settlement.as_ref().unwrap().returned
                    })
            })
    })
    .await;
    assert_eq!(ids(&x, M::Stop), stops, "no replay or extra operation");
}

async fn retained_unavailable(x: &ExecWorld, first: OpId) -> StopJournal {
    within(
        FIVE_S,
        "the original Unavailable answer is durable",
        async || {
            x.w.deps
                .ops
                .stop_journal(first)
                .await
                .unwrap()
                .is_some_and(|j| {
                    j.op.state == OpState::Failed
                        && j.settlement.is_some_and(|s| {
                            s.basis == StopSettlementBasis::RpcReturned
                                && s.returned == Some(OpOutcome::Failed("unavailable".into()))
                        })
                })
        },
    )
    .await;
    let original = x.w.deps.ops.stop_journal(first).await.unwrap().unwrap();
    assert!(original.context.is_some());
    original
}

async fn assert_blind_replacement(
    x: &ExecWorld,
    stops: &[OpId],
    first: OpId,
    reads: usize,
    original: &StopJournal,
    switch: fort_core::StopId,
) {
    assert_ne!(stops[0], stops[1]);
    assert_eq!(
        x.runtime
            .inner
            .calls()
            .methods()
            .iter()
            .filter(|m| **m == M::GetAgent)
            .count(),
        reads
    );
    assert_eq!(
        x.w.deps.ops.stop_journal(first).await.unwrap().unwrap(),
        *original
    );
    let fresh =
        x.w.deps
            .ops
            .stop_journal(stops[1])
            .await
            .unwrap()
            .unwrap()
            .context
            .unwrap();
    assert_eq!(
        fresh.target.sandbox,
        original.context.as_ref().unwrap().target.sandbox
    );
    assert!(matches!(fresh.owner, StopOwner::Restriction {
        cause: RestrictionStopCause::Switch { stop: Some(id) }, ..
    } if id == switch));
}

pub(super) async fn assert_original_retry_result(
    x: &ExecWorld,
    first: OpId,
    original: StopJournal,
) {
    use fort_store::types::{OpOutcome, StopSettlementBasis as B};
    let needs_observation = original.settlement.as_ref().is_none_or(|s| {
            s.return_pending || matches!(s.basis, B::CallInterrupted)
                || matches!((&s.basis, &s.outcome), (B::RpcReturned, OpOutcome::Failed(code)) if code != "denied" && code != "not_found")
        });
    if needs_observation {
        within(
            FIVE_S,
            "original exact postcondition recovered",
            async || {
                x.w.deps
                    .ops
                    .stop_journal(first)
                    .await
                    .unwrap()
                    .unwrap()
                    .settlement
                    .is_some_and(|s| matches!(s.basis, B::ObservedStopped { .. }))
            },
        )
        .await;
    }
    let recovered = x.w.deps.ops.stop_journal(first).await.unwrap().unwrap();
    assert_eq!(recovered.context, original.context);
    let result = recovered.settlement.as_ref().unwrap();
    if needs_observation {
        assert_eq!(result.outcome, OpOutcome::Succeeded);
        assert!(!result.return_pending);
        assert_eq!(
            result.returned,
            original.settlement.and_then(|s| s.returned)
        );
    } else {
        assert_eq!(
            recovered.settlement, original.settlement,
            "terminal real answer is immutable"
        );
    }
}
