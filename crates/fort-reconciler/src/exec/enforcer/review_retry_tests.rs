use super::*;
use fort_core::runtime::{ApplyId, OpId};

#[tokio::test(start_paused = true)]
async fn rtm_011_probe_case_reaches_actual_stop_once() {
    // contract: RTM-011
    for lowercase in [false, true] {
        let (x, probe) = probe_fixture(lowercase).await;
        let e = actor(&x);
        x.stop(StopScope::All, 203);
        let claimed = until(|| {
            e.claim_hook.claims.load(Ordering::SeqCst) > 0 || !ids(&x, M::Stop).is_empty()
        })
        .await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let issued = ids(&x, M::Stop).len() == 1;
        let settled = if issued {
            until(|| clean(&e)).await
        } else {
            false
        };
        let attempts = e.claim_hook.claims.load(Ordering::SeqCst);
        let calls = ids(&x, M::Stop);
        let row = if let Some(op) = calls.first() {
            x.w.deps.ops.stop_journal(*op).await.unwrap()
        } else {
            None
        };
        drain(&x).await;
        assert!(
            claimed && issued && settled,
            "probe lowercase={lowercase}, claimed={claimed}, attempts={attempts} must issue a genuine Stop"
        );
        assert_eq!(calls.len(), 1);
        let row = row.unwrap();
        assert_eq!(row.context.unwrap().target.probe, Some(probe));
        assert_eq!(row.op.state, OpState::Succeeded);
        assert_eq!(
            row.settlement.unwrap().basis,
            StopSettlementBasis::RpcReturned
        );
    }
}

async fn probe_fixture(lowercase: bool) -> (ExecWorld, ApplyId) {
    let x = ExecWorld::flaky();
    let a = x.agent().await;
    let observation = x
        .runtime
        .create_agent(
            &deployment(&a),
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([91; 16]),
        )
        .await
        .unwrap();
    x.runtime.inner.tick();
    let mut observed = x
        .runtime
        .inner
        .get_agent(&observation.sandbox)
        .await
        .unwrap()
        .unwrap();
    let probe = ApplyId::from_ulid(ulid::Ulid::from_bytes([0xab; 16]));
    let label = if lowercase {
        probe.to_string().to_ascii_lowercase()
    } else {
        probe.to_string()
    };
    observed.labels.insert("fort.io/probe".to_owned(), label);
    x.runtime.inner.oob_add(observed);
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    (x, probe)
}

#[tokio::test(start_paused = true)]
async fn stp_006_not_issued_backs_off_but_fresh_cause_bypasses() {
    // contract: STP-006
    // contract: RTM-011
    let x = rowless().await;
    let e = actor(&x);
    e.claim_hook.refuse.store(true, Ordering::SeqCst);
    let ledger_before = x.ledger.records().len();
    x.stop(StopScope::All, 204);
    let attempted = until(|| e.claim_hook.claims.load(Ordering::SeqCst) > 0).await;
    ticks(70).await;
    let first_window = e.claim_hook.claims.load(Ordering::SeqCst);
    if first_window == 1 {
        ticks(2_000).await;
    } // OLD already proves the hot loop; avoid manufacturing thousands more rows.
    let attempts = e.claim_hook.claims.load(Ordering::SeqCst);
    let growth = x.ledger.records().len() - ledger_before;
    let no_rpc = ids(&x, M::Stop).is_empty();
    // The injected refusal remains enabled: count actual new claim attempts.
    x.release(StopScope::All);
    x.stop(StopScope::All, 205);
    ticks(20).await;
    let bypass = e.claim_hook.claims.load(Ordering::SeqCst) > attempts;
    drain(&x).await;
    assert!(attempted && no_rpc && bypass);
    assert_eq!(
        first_window, 1,
        "no immediate retry after actual final-claim refusal"
    );
    assert!(
        (2..=6).contains(&attempts),
        "explicit 20-second retry window: {attempts}"
    );
    assert!(
        growth > 0 && growth <= 24,
        "bounded durable journal-intent/evidence growth: {growth}"
    );
}

#[tokio::test(start_paused = true)]
async fn stp_006_old_not_issued_cannot_backoff_new_owner() {
    // contract: STP-006
    // contract: RTM-011
    let x = rowless().await;
    let e = actor(&x);
    let (arrived, release) = e.claim_hook.hold_next();
    x.stop(StopScope::All, 206);
    let held = tokio::time::timeout(FIVE_S, arrived)
        .await
        .is_ok_and(|r| r.is_ok());
    x.release(StopScope::All);
    x.stop(StopScope::All, 207);
    x.runtime.hold_stop_answers(true);
    let new_issued = until(|| x.runtime.waiting(M::Stop) == 1).await;
    let owner = lock(&e.registry)
        .targets
        .values()
        .next()
        .unwrap()
        .receipt
        .clone();
    let _ = release.send(()); // Actual old consume refuses its now-obsolete owner key.
    ticks(20).await;
    let unchanged = {
        let registry = lock(&e.registry);
        let target = registry.targets.values().next().unwrap();
        target.backoff.is_zero()
            && target.receipt.as_ref().map(|r| (&r.owner, r.op))
                == owner.as_ref().map(|r| (&r.owner, r.op))
    };
    x.runtime.hold_stop_answers(false);
    let settled = until(|| clean(&e)).await;
    let calls = ids(&x, M::Stop);
    drain(&x).await;
    assert!(held && new_issued && unchanged && settled);
    assert_eq!(
        calls.len(),
        1,
        "old authority never reaches raw Runtime Stop"
    );
}
