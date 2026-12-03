use std::sync::Arc;
use std::time::Duration;

use fort_config::ConfigDuration;
use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{ApprovalState, GrantScope, GrantState};
use fort_core::{ApprovalId, GrantId};
use fort_store::StoreError;

use super::super::OpenOutcome;
use super::super::test_store::{Rig, T0, agent, ask, at, decision, grant_for, key_of};
use crate::model::ApprovalStep;

fn cfg() -> ApprovalsConfig {
    ApprovalsConfig {
        open_rate_per_agent_per_min: 600,
        ..ApprovalsConfig::default()
    }
}

async fn open(r: &Rig, call: u8, ttl: Option<Duration>) -> ApprovalId {
    let mut req = ask(agent(1), 1, call);
    req.ttl = ttl;
    match r.book.open_or_reuse(req, at(T0)).await.unwrap() {
        OpenOutcome::Opened(id) => id,
        other => panic!("{other:?}"),
    }
}

/// Commits an approve or a deny the way M05b's decide will, store first, index second.
fn decide(r: &Rig, id: ApprovalId, grant: Option<(u128, GrantScope, u32, Duration)>) {
    let a = r.store.mem().approvals[&id].clone();
    let g = grant.map(|(n, scope, uses, ttl)| grant_for(&a, n, scope, uses, ttl));
    r.store.commit_decision(id, g.as_ref(), at(T0));
    if let Some(g) = &g {
        r.book
            .settle(id, ApprovalStep::Approve { quorum_met: true });
        r.book.grants.insert(g, &a);
    } else {
        r.book.settle(id, ApprovalStep::Deny);
        let cooldown = r.book.deps.config.declined_cooldown.get();
        r.book.declined.insert(key_of(&a), id, at(T0), cooldown);
    }
}

/// The store's view, as the index should mirror it at `now`: pending ids, active unexpired
/// grants with their remaining uses, and denials inside the cooldown.
fn expected(r: &Rig, now: i64) -> (Vec<ApprovalId>, Vec<(GrantId, u32)>, usize) {
    let mem = r.store.mem();
    let pending = mem
        .approvals
        .values()
        .filter(|a| a.state == ApprovalState::Pending)
        .map(|a| a.id)
        .collect();
    let grants = mem
        .grants
        .values()
        .filter(|g| g.state == GrantState::Active && g.expires_at > at(now))
        .map(|g| (g.id, g.remaining_uses))
        .collect();
    let cooldown = 15 * 60_000;
    let declined = mem
        .declined
        .iter()
        .filter(|d| d.2.as_millis() + cooldown > now)
        .count();
    (pending, grants, declined)
}

#[tokio::test]
async fn apr_014_rebuild() {
    // contract: APR-014 — the indices rebuilt from the store equal the store, after a sweep.
    let r = Rig::new(cfg());
    let short = Some(Duration::from_mins(1));
    let stale = open(&r, 1, short).await;
    let live = open(&r, 2, None).await;
    let run = open(&r, 3, None).await;
    let once = open(&r, 4, None).await;
    let soon = open(&r, 5, None).await;
    let denied = open(&r, 6, None).await;
    decide(
        &r,
        run,
        Some((3, GrantScope::Run, 5, Duration::from_hours(1))),
    );
    decide(
        &r,
        once,
        Some((4, GrantScope::Once, 1, Duration::from_hours(1))),
    );
    decide(
        &r,
        soon,
        Some((5, GrantScope::Once, 1, Duration::from_secs(90))),
    );
    decide(&r, denied, None);
    let run_key = key_of(&r.store.mem().approvals[&run]);
    let f = r.book.lookup_grant(&run_key, at(T0)).unwrap();
    r.book.consume_all(&[f], decision(1), at(T0)).await.unwrap();
    let before = r.book.index_snapshot();
    assert_eq!(before, expected(&r, T0));

    // Restart two minutes later: the stale approval and the 90 s grant came due meanwhile.
    let now = T0 + 120_000;
    let restarted = Rig::over(Arc::clone(&r.store), cfg());
    let report = restarted.book.rebuild(at(now)).await.unwrap();
    assert_eq!((report.pending, report.grants, report.declined), (1, 2, 1));
    assert_eq!(restarted.book.index_snapshot(), expected(&restarted, now));
    let mem = r.store.mem();
    assert_eq!(mem.abandoned, 1);
    assert_eq!(mem.approvals[&stale].state, ApprovalState::Expired);
    let left = restarted.book.lookup_grant(&run_key, at(now)).unwrap();
    assert_eq!(left.id, f.id);
    // A rebuilt book reuses the pending approval instead of opening another (ENF-008).
    let again = restarted
        .book
        .open_or_reuse(ask(agent(1), 1, 2), at(now))
        .await
        .unwrap();
    assert_eq!(again, OpenOutcome::Reused(live));
    assert_eq!(
        restarted
            .book
            .declined(&key_of(&mem.approvals[&denied]), at(now)),
        Some(denied)
    );
}

#[tokio::test]
async fn rebuild_replaces_and_fails_closed() {
    let r = Rig::new(cfg());
    let id = open(&r, 1, None).await;
    decide(
        &r,
        id,
        Some((1, GrantScope::Once, 1, Duration::from_hours(1))),
    );
    r.store.fail_next(StoreError::Io);
    assert!(matches!(
        r.book.rebuild(at(T0)).await,
        Err(super::BookError::Store(StoreError::Io))
    ));
    assert_eq!(r.book.index_snapshot(), (vec![], vec![], 0));
    let report = r.book.rebuild(at(T0)).await.unwrap();
    assert_eq!((report.pending, report.grants), (0, 1));
    let again = r.book.rebuild(at(T0)).await.unwrap();
    assert_eq!(again, report);
    // A failure after the load (abandoning challenges, the expiry pass) also leaves it empty.
    for writes_before in [0, 1, 2] {
        r.store.fail_write_after(writes_before, StoreError::Io);
        assert!(r.book.rebuild(at(T0)).await.is_err());
        assert_eq!(r.book.index_snapshot(), (vec![], vec![], 0));
    }
}

#[tokio::test]
async fn a_grant_without_its_approval_is_not_indexed() {
    let r = Rig::new(cfg());
    let id = open(&r, 1, None).await;
    decide(
        &r,
        id,
        Some((1, GrantScope::Once, 1, Duration::from_hours(1))),
    );
    r.store.edit(|m| {
        m.approvals.remove(&id);
    });
    let report = r.book.rebuild(at(T0)).await.unwrap();
    assert_eq!(report.grants, 0);
    assert!(r.book.index_snapshot().1.is_empty());
}

#[tokio::test]
async fn apr_declined_index_cooldown() {
    // contract: ENF-018 — a denial blocks the same call of the same generation for the
    // cooldown, survives a restart, and a cooldown of 0 disables it.
    let r = Rig::new(cfg());
    let id = open(&r, 1, None).await;
    let key = key_of(&r.store.mem().approvals[&id]);
    decide(&r, id, None);
    let end = T0 + 15 * 60_000;
    assert_eq!(r.book.declined(&key, at(T0)), Some(id));
    assert_eq!(r.book.declined(&key, at(end - 1)), Some(id));
    assert_eq!(r.book.declined(&key, at(end)), None);
    let other_gen = fort_core::approval::GrantKey {
        generation: fort_core::Generation::new(2).unwrap(),
        ..key
    };
    assert_eq!(r.book.declined(&other_gen, at(T0)), None);

    let restarted = Rig::over(Arc::clone(&r.store), cfg());
    restarted.book.rebuild(at(T0 + 60_000)).await.unwrap();
    assert_eq!(restarted.book.declined(&key, at(T0 + 60_000)), Some(id));
    let late = Rig::over(Arc::clone(&r.store), cfg());
    late.book.rebuild(at(end)).await.unwrap();
    assert_eq!(late.book.declined(&key, at(end)), None);

    let off = ApprovalsConfig {
        declined_cooldown: ConfigDuration::from_secs(0),
        ..cfg()
    };
    let disabled = Rig::over(Arc::clone(&r.store), off);
    disabled.book.rebuild(at(T0)).await.unwrap();
    assert_eq!(disabled.book.declined(&key, at(T0)), None);

    // The later denial of the same key wins; ended cooldowns are forgotten by the sweep.
    r.book
        .declined
        .insert(key, id, at(T0 - 60_000), Duration::from_mins(1));
    assert_eq!(r.book.declined(&key, at(end - 1)), Some(id));
    r.book.declined.retain_live(at(end));
    assert_eq!(r.book.declined.len(), 0);
}

#[tokio::test]
async fn the_expiry_pass_drops_index_entries_the_store_no_longer_holds_pending() {
    // An index entry a race left behind (the store decided it meanwhile) goes at its expiry.
    let r = Rig::new(cfg());
    let id = open(&r, 1, None).await;
    r.store.edit(|m| {
        m.approvals.get_mut(&id).unwrap().state = ApprovalState::Approved;
    });
    r.book.expire_due(at(T0 + 60_000)).await.unwrap();
    assert_eq!(r.book.index_snapshot().0, [id]);
    r.book.expire_due(at(T0 + 15 * 60_000)).await.unwrap();
    assert!(r.book.index_snapshot().0.is_empty());
    assert!(
        r.notes
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|e| !matches!(e, fort_core::notify::ApprovalEvent::Expired(_)))
    );
}

#[tokio::test]
async fn probe_expiries_are_not_notified() {
    let r = Rig::new(cfg());
    r.book
        .set_probe_project(Some(super::super::test_store::project()));
    let id = open(&r, 1, None).await;
    let mut sub = r.book.subscribe();
    r.book.expire_due(at(T0 + 15 * 60_000)).await.unwrap();
    assert!(r.notes.0.lock().unwrap().is_empty());
    assert!(matches!(sub.try_recv(), Ok(fort_core::notify::ApprovalEvent::Expired(x)) if x == id));
}
