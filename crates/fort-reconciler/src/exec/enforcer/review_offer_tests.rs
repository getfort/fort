//! A worker offer whose waiter is gone stops waiting for proof that may never return.
use super::*;

#[tokio::test(start_paused = true)]
async fn rtm_011_revoked_worker_offer_stops_waiting_for_verification() {
    // contract: RTM-011
    // contract: ENF-011
    let (x, rows) = mapped(&["worker"]).await;
    let row = &rows[0];
    let e = actor(&x);
    let expected = x.w.deps.agents.get(row.agent_id).await.unwrap().unwrap();
    let lease = e
        .queue
        .lease_now(crate::QueueKey::Agent(row.agent_id))
        .await
        .unwrap();
    let pass = e.queue.stop_pass(&lease).unwrap();
    let offer = worker::WorkerStopOffer::for_test(&e, row, expected, pass).await;
    // A target whose proof is owed and whose next read is far away: only revocation can end
    // the wait.
    let key = format!("{}/{}", row.workspace.as_str(), row.name.as_str());
    {
        let mut registry = lock(&e.registry);
        let t = registry.targets.get_mut(&key).unwrap();
        t.proof = None;
        t.next_read = tokio::time::Instant::now() + std::time::Duration::from_hours(1);
    }
    let guard = offer.wait_guard();
    let waiting = tokio::spawn(authority::StopRequest::worker(e.clone(), offer).prepare());
    ticks(5).await;
    assert!(!waiting.is_finished(), "a live offer waits for proof");
    // Finishing the lease drops its token without cancelling it; the waiter leaves.
    e.queue.finish(lease, None);
    drop(guard);
    assert!(
        until(|| waiting.is_finished()).await,
        "a revoked offer stops waiting"
    );
    assert!(matches!(
        waiting.await.unwrap(),
        Err(fort_store::types::StopNotIssued::ObsoletePurpose)
    ));
    drain(&x).await;
}

#[tokio::test(start_paused = true)]
async fn rtm_011_a_replaced_or_absent_target_ends_a_worker_offers_wait() {
    // contract: RTM-011
    // contract: ENF-011
    for absent in [false, true] {
        let (x, rows) = mapped(&["worker"]).await;
        let row = &rows[0];
        let e = actor(&x);
        let expected = x.w.deps.agents.get(row.agent_id).await.unwrap().unwrap();
        let lease = e
            .queue
            .lease_now(crate::QueueKey::Agent(row.agent_id))
            .await
            .unwrap();
        let pass = e.queue.stop_pass(&lease).unwrap();
        let offer = worker::WorkerStopOffer::for_test(&e, row, expected, pass).await;
        let key = format!("{}/{}", row.workspace.as_str(), row.name.as_str());
        {
            let mut registry = lock(&e.registry);
            let t = registry.targets.get_mut(&key).unwrap();
            if absent {
                t.observe(None);
            } else {
                t.replace();
            }
        }
        // Its proof can never come: the request settles without a call, at once.
        let prepared = authority::StopRequest::worker(e.clone(), offer).prepare();
        let done = tokio::time::timeout(std::time::Duration::from_secs(1), prepared).await;
        assert!(
            matches!(
                done,
                Ok(Err(fort_store::types::StopNotIssued::IdentityMismatch))
            ),
            "absent={absent}: refused, not waiting"
        );
        e.queue.finish(lease, None);
        drain(&x).await;
    }
}
