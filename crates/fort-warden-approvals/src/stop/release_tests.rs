use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::approval::{
    ApprovalState, GrantState, RefusalReason, StopChange, StopCode, StopError, StopReason,
    StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::ledger::payload::{
    EntryBody, EntryKind, StopApplied, StopReleased, StopScopeName, StopTargetText,
};
use fort_core::ledger::{Actor, LedgerDraft as Draft, StreamRef, Via};
use fort_core::{ActorRef, PrincipalId, StopId, TimestampMs};
use fort_store::error::StoreError;

use super::test_store::{Rig, approve, eventually, now, open, person, refused_events, state, why};
use crate::book::OpenOutcome;
use crate::book::test_store::{agent, ask, key_of};

/// Stops `t` as `by` through `via`, persisted.
async fn stop(rig: &Rig, t: StopTarget, by: &ActorRef, via: StopVia, reason: &str) -> StopId {
    let reason = why(reason);
    let out = rig.stops.stop(t, by, via, reason.as_ref()).await.unwrap();
    assert!(out.persisted);
    out.stop_id
}

fn applied(d: &Draft) -> &StopApplied {
    match d.body() {
        EntryBody::StopApplied(s) => s,
        _ => panic!("not stop_applied"),
    }
}

fn released(d: &Draft) -> &StopReleased {
    match d.body() {
        EntryBody::StopReleased(s) => s,
        _ => panic!("not stop_released"),
    }
}

fn principal(pid: PrincipalId, via: Via) -> Actor {
    Actor::Principal {
        principal_id: pid,
        via,
        display: None,
    }
}

fn on(d: &Draft, stream: StreamRef) -> bool {
    d.stream_id() == &stream.id()
}

// contract: STP-005
#[tokio::test]
async fn stp_005_revoke_grants() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    let (ga, gb) = (open(&rig, a, 1).await, open(&rig, b, 1).await);
    let (grant_a, grant_b) = (approve(&rig, ga, 1).await, approve(&rig, gb, 2).await);
    let pending = open(&rig, a, 2).await;
    let out = rig
        .stops
        .stop(StopTarget::Agent(a), &person(), StopVia::Mcp, None)
        .await
        .unwrap();
    assert_eq!((out.approvals_refused, out.grants_revoked), (1, 1));
    let mem = rig.store.mem();
    assert_eq!(mem.grants[&grant_a.id].state, GrantState::Revoked);
    assert_eq!(mem.grants[&grant_b.id].state, GrantState::Active);
    let (key_a, key_b) = (key_of(&mem.approvals[&ga]), key_of(&mem.approvals[&gb]));
    assert_eq!(rig.book.lookup_grant(&key_a, now()), None);
    assert!(rig.book.lookup_grant(&key_b, now()).is_some());
    assert_eq!(state(&rig, pending).0, ApprovalState::Refused);
    // A global stop drops every grant from the index at once.
    stop(&rig, StopTarget::All, &person(), StopVia::Api, "").await;
    assert_eq!(
        rig.store.mem().grants[&grant_b.id].state,
        GrantState::Revoked
    );
    assert_eq!(rig.book.lookup_grant(&key_b, now()), None);
}

// contract: STP-005, STP-009
#[tokio::test]
async fn stp_005_one_unit_names_the_stop() {
    let rig = Rig::new().await;
    let a = agent(1);
    let mut changes = rig.stops.subscribe();
    let by = person();
    let id = stop(&rig, StopTarget::Agent(a), &by, StopVia::Mcp, "check").await;
    let units = rig.repo.engaged.lock().unwrap().clone();
    assert_eq!(units.len(), 1);
    let s = &units[0].stop;
    assert_eq!(
        (s.id, s.scope, s.via),
        (id, StopScope::Agent(a), StopVia::Mcp)
    );
    assert_eq!(
        (&s.stopped_by, s.reason.as_ref()),
        (&by, why("check").as_ref())
    );
    assert_eq!((s.released_at, s.released_by.as_ref()), (None, None));
    assert_eq!(units[0].outbox.len(), 1);
    let target = StopTarget::Agent(a);
    let change = StopChange::Stopped {
        target,
        stop_id: id,
    };
    assert_eq!(changes.try_recv().unwrap(), change);
    assert_eq!(*rig.kicks.0.lock().unwrap(), vec![a]);
}

// contract: STP-007
#[tokio::test]
async fn stp_007_persist_failure() {
    let rig = Rig::new().await;
    let a = agent(1);
    let pending = open(&rig, a, 1).await;
    rig.repo.down.store(true, Ordering::SeqCst);
    let (by, t) = (person(), StopTarget::Agent(a));
    let first = rig.stops.stop(t, &by, StopVia::Api, None).await;
    let Err(StopError::NotPersisted { stop_id }) = first else {
        panic!("expected NotPersisted, got {first:?}");
    };
    // Still denied, and reported as not persisted.
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert_eq!(rig.stops.unpersisted(), 1);
    let again = rig.stops.stop(t, &by, StopVia::Api, None).await;
    assert_eq!(again, Err(StopError::NotPersisted { stop_id }));
    let out = rig.book.open_or_reuse(ask(a, 1, 2), now()).await.unwrap();
    assert_eq!(out, OpenOutcome::AgentStopped(StopCode::AgentStopped));
    assert_eq!(state(&rig, pending).0, ApprovalState::Pending);
    // Retries keep failing while the store is down, then one persists.
    eventually(|| rig.repo.attempts.load(Ordering::SeqCst) >= 3).await;
    assert_eq!(rig.stops.unpersisted(), 1);
    rig.repo.down.store(false, Ordering::SeqCst);
    eventually(|| rig.stops.unpersisted() == 0).await;
    assert!(rig.repo.rows.lock().unwrap().contains_key(&stop_id));
    let refused = (ApprovalState::Refused, Some(RefusalReason::AgentStopped));
    assert_eq!(state(&rig, pending), refused);
    let events = refused_events(&rig);
    assert_eq!(events, vec![(pending, RefusalReason::AgentStopped)]);
    let persisted = rig.stops.stop(t, &by, StopVia::Api, None).await.unwrap();
    assert_eq!((persisted.stop_id, persisted.persisted), (stop_id, true));
}

// contract: STP-007, STP-008
#[tokio::test]
async fn stp_007_release_of_unpersisted_stop_writes_it_first() {
    let rig = Rig::new().await;
    let (a, by) = (agent(1), person());
    let t = StopTarget::Agent(a);
    rig.repo.fail_next(StoreError::Io);
    let first = rig.stops.stop(t, &by, StopVia::Api, None).await;
    assert!(matches!(first, Err(StopError::NotPersisted { .. })));
    // The store still fails: the release cannot write the stop, so the agent stays stopped.
    rig.repo.fail_next(StoreError::Io);
    let release = rig.stops.release(t, &by, None).await;
    assert_eq!(release, Err(StopError::Internal));
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    // Now it works: the stop is written, then released; the ledger has both.
    assert_eq!(rig.stops.release(t, &by, None).await, Ok(1));
    assert_eq!(rig.stops.is_stopped(a), None);
    assert_eq!(rig.stops.unpersisted(), 0);
    let kinds: Vec<_> = rig.repo.outbox().iter().map(Draft::kind).collect();
    assert_eq!(kinds, vec![EntryKind::StopApplied, EntryKind::StopReleased]);
    // The retry task finds nothing left to write.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(rig.repo.engaged.lock().unwrap().len(), 1);
}

// contract: STP-008
#[tokio::test]
async fn stp_008_release() {
    let rig = Rig::new().await;
    let a = agent(1);
    let (refused, approved) = (open(&rig, a, 1).await, open(&rig, a, 2).await);
    let grant = approve(&rig, approved, 1).await;
    stop(&rig, StopTarget::Agent(a), &person(), StopVia::Api, "").await;
    rig.kicks.0.lock().unwrap().clear();
    let admin = ActorRef::break_glass(0);
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(1)
    );
    assert_eq!(rig.stops.is_stopped(a), None);
    assert_eq!(*rig.kicks.0.lock().unwrap(), vec![a]);
    // Nothing revives: the refused approval stays refused, the revoked grant stays revoked
    // and out of the index, and the same call asks again.
    let mem = rig.store.mem();
    assert_eq!(mem.approvals[&refused].state, ApprovalState::Refused);
    assert_eq!(mem.grants[&grant.id].state, GrantState::Revoked);
    let key = key_of(&mem.approvals[&approved]);
    assert_eq!(rig.book.lookup_grant(&key, now()), None);
    rig.book.rebuild(now()).await.unwrap();
    assert_eq!(rig.book.lookup_grant(&key, now()), None);
    let again = rig.book.open_or_reuse(ask(a, 1, 1), now()).await.unwrap();
    assert!(matches!(again, OpenOutcome::Opened(id) if id != refused));
}

// contract: STP-008
#[tokio::test]
async fn stp_008_release_scope_and_failure() {
    let rig = Rig::new().await;
    let a = agent(1);
    let id = stop(&rig, StopTarget::Agent(a), &person(), StopVia::Api, "").await;
    stop(&rig, StopTarget::All, &person(), StopVia::Api, "").await;
    let mut changes = rig.stops.subscribe();
    let admin = ActorRef::break_glass(0);
    // A failed release leaves the target stopped.
    rig.repo.fail_next(StoreError::Io);
    let failed = rig.stops.release(StopTarget::Agent(a), &admin, None).await;
    assert_eq!(failed, Err(StopError::Internal));
    assert_eq!(rig.stops.snapshot().unwrap().agents.get(&a), Some(&id));
    // ReleaseAll releases the global stop only.
    assert_eq!(
        rig.stops.release(StopTarget::All, &admin, None).await,
        Ok(1)
    );
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    let done = why("done");
    let release = rig
        .stops
        .release(StopTarget::Agent(a), &admin, done.as_ref());
    assert_eq!(release.await, Ok(1));
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(0)
    );
    let all = StopChange::Released {
        target: StopTarget::All,
    };
    assert_eq!(changes.try_recv().unwrap(), all);
    let one = StopChange::Released {
        target: StopTarget::Agent(a),
    };
    assert_eq!(changes.try_recv().unwrap(), one);
}

// contract: STP-009
#[tokio::test]
async fn stp_009_ledger_entry_fields() {
    let rig = Rig::new().await;
    let (a, by) = (agent(1), person());
    let pid = by.principal_id().unwrap();
    let mine = stop(
        &rig,
        StopTarget::Agent(a),
        &by,
        StopVia::Slack,
        "loops\u{202e}",
    )
    .await;
    let reason = "signal s1: exfil";
    let global = stop(
        &rig,
        StopTarget::All,
        &ActorRef::system(),
        StopVia::Signal,
        reason,
    )
    .await;
    let drafts = rig.repo.outbox();
    assert_eq!(drafts.len(), 2);
    let (d, s) = (&drafts[0], applied(&drafts[0]));
    assert!(on(d, StreamRef::Agent(a)));
    assert_eq!(d.actor(), &principal(pid, Via::Slack));
    let want = (
        mine,
        StopScopeName::Agent,
        StopTargetText::Agent(a),
        StopVia::Slack,
    );
    assert_eq!((s.stop_id, s.scope, s.target, s.via), want);
    assert_eq!(s.reason.as_ref().map(StopReason::as_str), Some("loops"));
    let (d, s) = (&drafts[1], applied(&drafts[1]));
    assert!(on(d, StreamRef::System));
    assert_eq!(d.actor(), &Actor::System {});
    let want = (
        global,
        StopScopeName::All,
        StopTargetText::All,
        StopVia::Signal,
    );
    assert_eq!((s.stop_id, s.scope, s.target, s.via), want);
    assert_eq!(s.reason.as_ref().map(StopReason::as_str), Some(reason));
}

// contract: STP-009
#[tokio::test]
async fn stp_009_release_entry_fields() {
    let rig = Rig::new().await;
    let (a, by) = (agent(1), person());
    let pid = by.principal_id().unwrap();
    let mine = stop(&rig, StopTarget::Agent(a), &by, StopVia::Cli, "").await;
    let global = stop(&rig, StopTarget::All, &by, StopVia::Api, "").await;
    let admin = ActorRef::break_glass(1_000);
    let clear = why("clear");
    rig.stops
        .release(StopTarget::All, &admin, clear.as_ref())
        .await
        .unwrap();
    rig.stops
        .release(StopTarget::Agent(a), &by, None)
        .await
        .unwrap();
    let drafts = rig.repo.outbox();
    assert_eq!(drafts.len(), 4);
    let (d, r) = (&drafts[2], released(&drafts[2]));
    assert!(on(d, StreamRef::System));
    assert_eq!(d.actor(), &Actor::BreakGlass { uid: 1_000 });
    let reason = r.reason.as_ref().map(StopReason::as_str);
    assert_eq!(
        (r.stop_id, r.target, reason),
        (global, StopTargetText::All, Some("clear"))
    );
    let (d, r) = (&drafts[3], released(&drafts[3]));
    assert!(on(d, StreamRef::Agent(a)));
    assert_eq!(d.actor(), &principal(pid, Via::Api));
    assert_eq!(
        (r.stop_id, r.target, r.reason.clone()),
        (mine, StopTargetText::Agent(a), None)
    );
}

// contract: STP-009, ENF-011
#[tokio::test]
async fn stp_009_unnameable_actor_still_stops() {
    let rig = Rig::new().await;
    let (a, b) = (agent(1), agent(2));
    let plugin = ActorRef::plugin("pager").unwrap();
    stop(&rig, StopTarget::Agent(a), &plugin, StopVia::Api, "").await;
    stop(&rig, StopTarget::Agent(b), &person(), StopVia::Signal, "").await;
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    assert_eq!(rig.stops.is_stopped(b), Some(StopScope::Agent(b)));
    // Recorded as fortd itself; the row keeps who asked.
    let drafts = rig.repo.outbox();
    assert!(drafts.iter().all(|d| d.actor() == &Actor::System {}));
    let units = rig.repo.engaged.lock().unwrap().clone();
    assert_eq!(units[0].stop.stopped_by, plugin);
    // Removing a brake is refused for such an actor.
    let release = rig.stops.release(StopTarget::Agent(a), &plugin, None).await;
    assert_eq!(release, Err(StopError::Internal));
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
}

// contract: STP-007, STP-008
#[tokio::test]
async fn stp_007_adopts_a_stop_the_store_already_holds() {
    let rig = Rig::new().await;
    let (a, by) = (agent(1), person());
    // A row this process does not know (e.g. an attempt that committed but reported failure).
    let theirs = stop(&rig, StopTarget::Agent(a), &by, StopVia::Api, "").await;
    let admin = ActorRef::break_glass(0);
    let row = rig.repo.rows.lock().unwrap()[&theirs].clone();
    rig.stops
        .release(StopTarget::Agent(a), &admin, None)
        .await
        .unwrap();
    rig.repo.rows.lock().unwrap().insert(theirs, row);
    // One approval the store already refused, one it still holds pending.
    let (gone, still) = (open(&rig, a, 1).await, open(&rig, a, 2).await);
    rig.store.edit(|m| {
        let x = m.approvals.get_mut(&gone).unwrap();
        x.state = ApprovalState::Refused;
        x.refusal_reason = Some(RefusalReason::AgentStopped);
    });
    let out = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Api, None);
    assert_eq!(out.await.unwrap().stop_id, theirs);
    assert_eq!(rig.stops.snapshot().unwrap().agents.get(&a), Some(&theirs));
    let events = refused_events(&rig);
    assert!(events.contains(&(gone, RefusalReason::AgentStopped)));
    assert!(events.contains(&(still, RefusalReason::AgentStopped)));
    let refused = (ApprovalState::Refused, Some(RefusalReason::AgentStopped));
    assert_eq!(state(&rig, still), refused);
    // The release names the store's row, so it completes.
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(1)
    );
    assert_eq!(rig.stops.is_stopped(a), None);
}

// contract: STP-008
#[tokio::test]
async fn stp_008_release_already_committed_completes() {
    let rig = Rig::new().await;
    let a = agent(1);
    let id = stop(&rig, StopTarget::Agent(a), &person(), StopVia::Api, "").await;
    // The store released it, but the answer was lost: the retry sees `Conflict`.
    rig.repo
        .rows
        .lock()
        .unwrap()
        .get_mut(&id)
        .unwrap()
        .released_at = Some(now());
    let admin = ActorRef::break_glass(0);
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(1)
    );
    assert_eq!(rig.stops.is_stopped(a), None);
}

// contract: STP-007, STP-008
#[tokio::test]
async fn stp_007_failed_adoption_keeps_our_stop_until_it_succeeds() {
    let rig = Rig::new().await;
    let (a, by) = (agent(1), person());
    // The store holds an active stop this process does not know.
    let theirs = stop(&rig, StopTarget::Agent(a), &by, StopVia::Api, "").await;
    let admin = ActorRef::break_glass(0);
    let row = rig.repo.rows.lock().unwrap()[&theirs].clone();
    rig.stops
        .release(StopTarget::Agent(a), &admin, None)
        .await
        .unwrap();
    rig.repo.rows.lock().unwrap().insert(theirs, row);
    let pending = open(&rig, a, 1).await;
    // Adoption fails after the engage found the store's row (the refusal pass fails).
    rig.repo.refuse_down.store(true, Ordering::SeqCst);
    let first = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Api, None)
        .await;
    let Err(StopError::NotPersisted { stop_id: ours }) = first else {
        panic!("expected NotPersisted, got {first:?}");
    };
    assert_ne!(ours, theirs);
    // Our stop stays in the set and waiting: a release must write it first, and cannot.
    assert_eq!(rig.stops.snapshot().unwrap().agents.get(&a), Some(&ours));
    assert_eq!(rig.stops.unpersisted(), 1);
    let release = rig.stops.release(StopTarget::Agent(a), &admin, None).await;
    assert_eq!(release, Err(StopError::Internal));
    assert!(rig.repo.rows.lock().unwrap()[&theirs].released_at.is_none());
    // Once adoption succeeds, the set holds the store's row and a release releases it.
    rig.repo.refuse_down.store(false, Ordering::SeqCst);
    eventually(|| rig.stops.unpersisted() == 0).await;
    assert_eq!(rig.stops.snapshot().unwrap().agents.get(&a), Some(&theirs));
    assert_eq!(state(&rig, pending).0, ApprovalState::Refused);
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(1)
    );
    let rows = rig.repo.rows.lock().unwrap();
    assert!(rows.values().all(|r| r.released_at.is_some()));
    assert_eq!(rig.stops.is_stopped(a), None);
}

// contract: STP-001, STP-007
// A clock the ledger cannot stamp still stops: the stop takes effect and drops grants, answers
// `NotPersisted`, and is written with its entry once the clock can be stamped.
#[tokio::test]
async fn stp_007_unstampable_clock_still_stops() {
    let rig = Rig::new().await;
    let a = agent(1);
    let approved = open(&rig, a, 1).await;
    approve(&rig, approved, 1).await;
    *rig.clock.0.lock().unwrap() = Some(TimestampMs::from_millis(i64::MAX));
    let out = rig
        .stops
        .stop(StopTarget::Agent(a), &person(), StopVia::Cli, None)
        .await;
    let Err(StopError::NotPersisted { stop_id }) = out else {
        panic!("not a pending stop: {out:?}");
    };
    assert_eq!(rig.stops.is_stopped(a), Some(StopScope::Agent(a)));
    let key = key_of(&rig.store.mem().approvals[&approved]);
    assert_eq!(rig.book.lookup_grant(&key, now()), None);
    *rig.clock.0.lock().unwrap() = None;
    eventually(|| rig.stops.unpersisted() == 0).await;
    let written = rig.repo.outbox();
    assert!(written.iter().any(|d| applied_to(d, stop_id)));
}

fn applied_to(d: &Draft, id: StopId) -> bool {
    matches!(d.body(), EntryBody::StopApplied(s) if s.stop_id == id)
}
