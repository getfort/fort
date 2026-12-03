use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Poll;

use fort_core::approval::{
    ApprovalState, RefusalReason, StopCode, StopError, StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::{ActorRef, OrgId};
use fort_store::error::StoreError;
use fort_store::types::ApprovalFilter;
use tokio::sync::Notify;

use super::test_store::{MemStops, Rig, eventually, now, open, person, refused_events, state, why};
use crate::book::OpenOutcome;
use crate::book::test_store::{agent, ask};

// contract: STP-001, ENF-003
#[test]
fn stp_001_effect_before_return() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let rig = Rig::new().await;
        let a = agent(1);
        let seq = Arc::new(AtomicU64::new(0));
        let done = Arc::new(AtomicBool::new(false));
        // A fake gate view (M04a unmerged): every request reads the set first, as M04b will.
        let gate = {
            let (stops, seq, done) = (Arc::clone(&rig.stops), Arc::clone(&seq), Arc::clone(&done));
            std::thread::spawn(move || {
                let mut log = Vec::new();
                while !done.load(Ordering::SeqCst) {
                    let received = seq.fetch_add(1, Ordering::SeqCst);
                    let set = stops.snapshot().unwrap();
                    log.push((received, set.covering(&a, &[]).is_none()));
                }
                log
            })
        };
        while seq.load(Ordering::SeqCst) < 1_000 {
            tokio::task::yield_now().await;
        }
        let out = rig
            .stops
            .stop(StopTarget::Agent(a), &person(), StopVia::Api, None)
            .await
            .unwrap();
        let returned = seq.fetch_add(1, Ordering::SeqCst);
        while seq.load(Ordering::SeqCst) < returned + 1_000 {
            tokio::task::yield_now().await;
        }
        done.store(true, Ordering::SeqCst);
        let log = gate.join().unwrap();
        assert!(out.persisted);
        assert!(log.iter().any(|(r, allowed)| *r < returned && *allowed));
        assert!(log.iter().any(|(r, _)| *r > returned));
        assert!(
            log.iter()
                .filter(|(r, _)| *r > returned)
                .all(|(_, allowed)| !allowed),
            "an allow was received after Stop returned"
        );
    });
}

// contract: ENF-003
#[tokio::test]
async fn stp_enf_003_set_the_gate_reads_first() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    let by = person();
    rig.stops
        .stop(StopTarget::Agent(a), &by, StopVia::Cli, None)
        .await
        .unwrap();
    let set = rig.stops.snapshot().unwrap();
    assert_eq!(set.covering(&a, &[]), Some(StopCode::AgentStopped));
    assert_eq!(set.covering(&b, &[]), None);
    assert_eq!(set.covering(&b, &[a]), Some(StopCode::TreeStopped));
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert_eq!(rig.stops.is_stopped(b), None);
    // The book asks the same switch before opening anything.
    let out = rig.book.open_or_reuse(ask(a, 1, 1), now()).await.unwrap();
    assert_eq!(out, OpenOutcome::AgentStopped(StopCode::AgentStopped));
    rig.stops
        .stop(StopTarget::All, &by, StopVia::Api, None)
        .await
        .unwrap();
    // A global stop wins over the agent's own.
    let set = rig.stops.snapshot().unwrap();
    assert_eq!(set.covering(&a, &[]), Some(StopCode::AllStopped));
    assert_eq!(rig.stops.is_stopped(b), Some(StopScope::All));
    let out = rig.book.open_or_reuse(ask(b, 1, 1), now()).await.unwrap();
    assert_eq!(out, OpenOutcome::AgentStopped(StopCode::AllStopped));
}

// contract: STP-002
#[tokio::test]
async fn stp_002_restart() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    rig.stops
        .stop(StopTarget::Agent(a), &person(), StopVia::Api, None)
        .await
        .unwrap();
    // A pending approval of `a` the store still holds (a row the stop could not have seen).
    let stray = open(&rig, b, 1).await;
    rig.store.edit(|m| {
        let row = m.approvals.get_mut(&stray).unwrap();
        row.agent_id = a;
    });
    // kill -9: a new book and switch over the same tables.
    let after = Rig::over(Arc::clone(&rig.repo));
    assert!(!after.stops.ready());
    assert_eq!(after.stops.is_stopped(b), Some(StopScope::All));
    assert!(after.stops.snapshot().is_none());
    assert_eq!(after.stops.load().await.unwrap(), 1);
    assert!(after.stops.ready());
    assert_eq!(after.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert_eq!(after.stops.is_stopped(b), None);
    assert_eq!(
        state(&after, stray),
        (ApprovalState::Refused, Some(RefusalReason::AgentStopped))
    );
    after.book.rebuild(now()).await.unwrap();
    let out = after.book.open_or_reuse(ask(a, 1, 2), now()).await.unwrap();
    assert_eq!(out, OpenOutcome::AgentStopped(StopCode::AgentStopped));
    // Loading again keeps what is in effect.
    assert_eq!(after.stops.load().await.unwrap(), 1);
    assert_eq!(after.stops.is_stopped(a), Some(StopScope::Agent(a)));
}

// contract: STP-002
#[tokio::test]
async fn stp_002_failed_load_stays_stopped() {
    let rig = Rig::over(Arc::new(MemStops::default()));
    rig.repo.fail_next(StoreError::Io);
    assert!(rig.stops.load().await.is_err());
    assert!(!rig.stops.ready());
    assert_eq!(rig.stops.is_stopped(agent(1)), Some(StopScope::All));
    let by = person();
    let stop = rig
        .stops
        .stop(StopTarget::All, &by, StopVia::Api, None)
        .await;
    assert_eq!(stop, Err(StopError::Internal));
    assert_eq!(
        rig.stops.release(StopTarget::All, &by, None).await,
        Err(StopError::Internal)
    );
}

// contract: STP-003
#[tokio::test]
async fn stp_003_refuse_pending() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    let (a1, a2, b1) = (
        open(&rig, a, 1).await,
        open(&rig, a, 2).await,
        open(&rig, b, 1).await,
    );
    let out = rig
        .stops
        .stop(
            StopTarget::Agent(a),
            &person(),
            StopVia::Slack,
            why("runaway").as_ref(),
        )
        .await
        .unwrap();
    assert_eq!((out.approvals_refused, out.grants_revoked), (2, 0));
    for id in [a1, a2] {
        assert_eq!(
            state(&rig, id),
            (ApprovalState::Refused, Some(RefusalReason::AgentStopped))
        );
    }
    assert_eq!(state(&rig, b1), (ApprovalState::Pending, None));
    let pending: Vec<_> = rig
        .book
        .pending_snapshot(&ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: None,
            state: None,
        })
        .iter()
        .map(|x| x.id)
        .collect();
    assert_eq!(pending, vec![b1]);
    let mut events = refused_events(&rig);
    events.sort_by_key(|e| e.0);
    let mut want = vec![
        (a1, RefusalReason::AgentStopped),
        (a2, RefusalReason::AgentStopped),
    ];
    want.sort_by_key(|e| e.0);
    assert_eq!(events, want);
    // A global stop refuses the rest as `global_stop`.
    let all = rig
        .stops
        .stop(
            StopTarget::All,
            &ActorRef::system(),
            StopVia::Signal,
            why("signal s1: x").as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(all.approvals_refused, 1);
    assert_eq!(
        state(&rig, b1),
        (ApprovalState::Refused, Some(RefusalReason::GlobalStop))
    );
}

// contract: STP-003
#[tokio::test]
async fn stp_003_in_flight_open_is_refused() {
    let rig = Rig::new().await;
    let a = agent(1);
    let stalled = rig.store.stall();
    let opening = {
        let book = Arc::clone(&rig.book);
        tokio::spawn(async move { book.open_or_reuse(ask(a, 1, 1), now()).await })
    };
    // The open passes its stop check and waits inside the store write, holding the barrier.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let stopping = {
        let stops = Arc::clone(&rig.stops);
        tokio::spawn(async move {
            stops
                .stop(StopTarget::Agent(a), &person(), StopVia::Api, None)
                .await
        })
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert!(
        !stopping.is_finished(),
        "the stop must wait for the open in flight"
    );
    stalled.notify_one();
    let OpenOutcome::Opened(id) = opening.await.unwrap().unwrap() else {
        panic!("the open passed its check before the stop");
    };
    let out = stopping.await.unwrap().unwrap();
    assert_eq!(out.approvals_refused, 1);
    assert_eq!(
        state(&rig, id),
        (ApprovalState::Refused, Some(RefusalReason::AgentStopped))
    );
}

// design/03 §3.13: stopping a stopped target returns its stop, no new row.
#[tokio::test]
async fn stp_stop_is_idempotent() {
    let rig = Rig::new().await;
    let a = agent(1);
    let by = person();
    let first = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Api, None)
        .await
        .unwrap();
    let second = rig
        .stops
        .stop(
            StopTarget::Agent(a),
            &by,
            StopVia::Cli,
            why("again").as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(second.stop_id, first.stop_id);
    assert_eq!(second.effective_at, first.effective_at);
    assert!(second.persisted);
    assert_eq!(rig.repo.engaged.lock().unwrap().len(), 1);
}

// contract: STP-007
#[tokio::test]
async fn stp_007_caller_gone_stop_still_written() {
    let rig = Rig::new().await;
    let a = agent(1);
    let stalled = rig.store.stall();
    let opening = {
        let book = Arc::clone(&rig.book);
        tokio::spawn(async move { book.open_or_reuse(ask(a, 1, 1), now()).await })
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    // The caller gives up while the stop waits for the open's barrier.
    let by = person();
    let call = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Api, None);
    let gave_up = tokio::time::timeout(std::time::Duration::from_millis(20), call).await;
    assert!(gave_up.is_err());
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    // The reconciler is told at step 2, not after the barriers and the write.
    assert_eq!(*rig.kicks.0.lock().unwrap(), vec![a]);
    stalled.notify_one();
    let OpenOutcome::Opened(id) = opening.await.unwrap().unwrap() else {
        panic!("the open passed its check before the stop");
    };
    eventually(|| rig.stops.unpersisted() == 0).await;
    assert_eq!(rig.repo.engaged.lock().unwrap().len(), 1);
    let refused = (ApprovalState::Refused, Some(RefusalReason::AgentStopped));
    assert_eq!(state(&rig, id), refused);
}

// contract: STP-002
#[tokio::test]
async fn stp_002_failed_refusal_pass_stays_unloaded() {
    let rig = Rig::new().await;
    let a = agent(1);
    let by = person();
    let stop = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Api, None);
    stop.await.unwrap();
    let after = Rig::over(Arc::clone(&rig.repo));
    after.store.fail_next(StoreError::Io);
    assert!(after.stops.load().await.is_err());
    assert!(!after.stops.ready());
    assert_eq!(after.stops.is_stopped(agent(2)), Some(StopScope::All));
    assert_eq!(after.stops.load().await.unwrap(), 1);
    assert_eq!(after.stops.is_stopped(a), Some(StopScope::Agent(a)));
}

// contract: STP-006 (step 6), STP-008
#[tokio::test]
async fn stp_global_stop_and_release_kick_every_agent() {
    let rig = Rig::new().await;
    // Two agents that never opened an approval: the book has never seen them.
    let (x, y) = (agent(7), agent(8));
    *rig.dir.agents.lock().unwrap() = vec![x, y];
    rig.dir.down.store(true, Ordering::SeqCst);
    let by = person();
    rig.stops
        .stop(StopTarget::All, &by, StopVia::Api, None)
        .await
        .unwrap();
    // Listing fails at first; the kick is retried until it succeeds.
    assert!(rig.kicks.0.lock().unwrap().is_empty());
    rig.dir.down.store(false, Ordering::SeqCst);
    let kicked = |a| rig.kicks.0.lock().unwrap().contains(&a);
    eventually(|| kicked(x) && kicked(y)).await;
    rig.kicks.0.lock().unwrap().clear();
    let admin = ActorRef::break_glass(0);
    assert_eq!(
        rig.stops.release(StopTarget::All, &admin, None).await,
        Ok(1)
    );
    eventually(|| kicked(x) && kicked(y)).await;
}

// contract: STP-003, STP-008
// A release takes the barriers of the stop it releases: a `ReleaseAll` that read its agents
// before a `StopAll` engaged must not write that stop around an open in flight.
#[tokio::test]
async fn stp_003_release_waits_for_the_stops_own_barriers() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    open(&rig, a, 1).await;
    let held = rig.book.agent_barrier(a).await;
    let admin = ActorRef::break_glass(0);
    let releasing = {
        let (stops, admin) = (Arc::clone(&rig.stops), admin.clone());
        tokio::spawn(async move { stops.release(StopTarget::All, &admin, None).await })
    };
    let stalled = rig.store.stall();
    let opening = {
        let book = Arc::clone(&rig.book);
        tokio::spawn(async move { book.open_or_reuse(ask(b, 1, 1), now()).await })
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let stopping = {
        let stops = Arc::clone(&rig.stops);
        tokio::spawn(async move {
            stops
                .stop(StopTarget::All, &person(), StopVia::Api, None)
                .await
        })
    };
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    drop(held);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    stalled.notify_one();
    let OpenOutcome::Opened(id) = opening.await.unwrap().unwrap() else {
        panic!("b's open passed its check before the stop");
    };
    stopping.await.unwrap().unwrap();
    let released = releasing.await.unwrap();
    // Either the release saw no stop, or it released one whose engage refused b's approval.
    assert_eq!(
        state(&rig, id),
        (ApprovalState::Refused, Some(RefusalReason::GlobalStop)),
        "release {released:?}"
    );
}

// contract: STP-007
#[tokio::test]
async fn stp_007_answer_names_the_stop_it_wrote() {
    let rig = Rig::new().await;
    let a = agent(1);
    let pending = open(&rig, a, 1).await;
    let (by, t) = (person(), StopTarget::Agent(a));
    // The first stop's write commits, but its caller has not resumed yet...
    let mut first = std::pin::pin!(rig.stops.stop(t, &by, StopVia::Api, None));
    let polled = std::future::poll_fn(|cx| Poll::Ready(first.as_mut().poll(cx))).await;
    assert!(polled.is_pending());
    eventually(|| rig.repo.engaged.lock().unwrap().len() == 1).await;
    let s1 = rig.repo.engaged.lock().unwrap()[0].stop.id;
    // ...while another caller releases it and a second stop fails to persist.
    assert_eq!(rig.stops.release(t, &by, None).await, Ok(1));
    rig.repo.down.store(true, Ordering::SeqCst);
    let second = rig.stops.stop(t, &by, StopVia::Api, None).await;
    let Err(StopError::NotPersisted { stop_id: s2 }) = second else {
        panic!("expected NotPersisted, got {second:?}");
    };
    let out = first.await.unwrap();
    assert_ne!(out.stop_id, s2);
    assert_eq!((out.stop_id, out.approvals_refused), (s1, 1));
    assert_eq!(state(&rig, pending).0, ApprovalState::Refused);
}

// contract: STP-002, STP-007
#[tokio::test]
async fn stp_007_release_completes_after_its_caller_is_gone() {
    let rig = Rig::new().await;
    let a = agent(1);
    let (by, t) = (person(), StopTarget::Agent(a));
    let first = rig.stops.stop(t, &by, StopVia::Api, None).await.unwrap();
    let pause = Arc::new(Notify::new());
    *rig.repo.after_release.lock().unwrap() = Some(Arc::clone(&pause));
    // The caller gives up after the release committed, before it left the set.
    let call = rig.stops.release(t, &by, None);
    let gave_up = tokio::time::timeout(std::time::Duration::from_millis(20), call).await;
    assert!(gave_up.is_err());
    assert_eq!(rig.repo.released.lock().unwrap().len(), 1);
    *rig.repo.after_release.lock().unwrap() = None;
    pause.notify_one();
    eventually(|| rig.stops.is_stopped(a).is_none()).await;
    // A new stop writes its own row: it is still in effect after a restart.
    let second = rig.stops.stop(t, &by, StopVia::Api, None).await.unwrap();
    assert_ne!(second.stop_id, first.stop_id);
    let after = Rig::over(Arc::clone(&rig.repo));
    after.start().await;
    assert_eq!(after.stops.is_stopped(a), Some(StopScope::Agent(a)));
}

// contract: STP-001, STP-007
#[tokio::test]
async fn stp_001_stop_during_a_committing_release_still_stops() {
    let rig = Rig::new().await;
    let a = agent(1);
    let (by, t) = (person(), StopTarget::Agent(a));
    let first = rig.stops.stop(t, &by, StopVia::Api, None).await.unwrap();
    let pause = Arc::new(Notify::new());
    *rig.repo.after_release.lock().unwrap() = Some(Arc::clone(&pause));
    let (stops, who) = (Arc::clone(&rig.stops), by.clone());
    let releasing = tokio::spawn(async move { stops.release(t, &who, None).await });
    eventually(|| rig.repo.released.lock().unwrap().len() == 1).await;
    // The release has committed but its stop is still in the set when this stop arrives.
    let (stops, who) = (Arc::clone(&rig.stops), by.clone());
    let stopping = tokio::spawn(async move { stops.stop(t, &who, StopVia::Signal, None).await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    *rig.repo.after_release.lock().unwrap() = None;
    pause.notify_one();
    assert_eq!(releasing.await.unwrap(), Ok(1));
    let out = stopping.await.unwrap().unwrap();
    assert_ne!(out.stop_id, first.stop_id);
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert_eq!(rig.repo.engaged.lock().unwrap().len(), 2);
}
