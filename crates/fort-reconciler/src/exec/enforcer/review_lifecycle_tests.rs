use super::super::registry::Target;
use super::*;
use support::reads::Read;

#[tokio::test(start_paused = true)]
async fn rtm_003_ended_absent_target_retires_without_expiring_inbox() {
    // contract: RTM-003
    // contract: RTM-011
    let (x, rows) = mapped(&["cold", "sentinel"]).await;
    let e = actor(&x);
    let cold = Identity::mapped(&rows[0]).key();
    let sentinel = Identity::mapped(&rows[1]).key();
    let inbox = e.peek_discoveries();
    let cold_entry = inbox
        .iter()
        .find(|(_, s)| s.observation.sandbox.id.as_ref() == Some(&rows[0].sandbox_id))
        .cloned();
    let live_before = reads(&x, &sentinel);
    end(&x, &rows[0]).await;
    x.runtime.inner.oob_delete(&sref(&rows[0])).unwrap();
    let retired = until(|| !lock(&e.registry).targets.contains_key(&cold)).await;
    let cold_before = reads(&x, &cold);
    ticks(250).await;
    let quiet = reads(&x, &cold) == cold_before;
    let live_polled = reads(&x, &sentinel) >= live_before + 2;
    let retained = cold_entry
        .as_ref()
        .is_some_and(|entry| e.peek_discoveries().contains(entry));
    if let Some((id, _)) = &cold_entry {
        e.ack_discovery(*id);
    }
    let expected: Vec<_> = inbox
        .into_iter()
        .filter(|entry| Some(entry) != cold_entry.as_ref())
        .collect();
    let exact_ack = e.peek_discoveries() == expected;
    drain(&x).await;
    assert!(
        retired && quiet && live_polled,
        "retire only cold work; sentinel proves ticks progressed"
    );
    assert!(
        retained && exact_ack,
        "target retirement never expires unacknowledged discovery"
    );
}

#[tokio::test(start_paused = true)]
async fn rtm_011_same_key_publication_invalidates_held_retirement() {
    // contract: RTM-011
    // contract: STP-006
    let (x, rows) = mapped(&["cold", "stop-control"]).await;
    let e = actor(&x);
    let key = Identity::mapped(&rows[0]).key();
    x.runtime
        .inner
        .script_phases(&sref(&rows[0]), vec![(SandboxPhase::Completed, 1)])
        .unwrap();
    x.runtime.inner.tick();
    // Hold a genuine non-up adoption publication, then deliver it during map lookup.
    let publication = x
        .runtime
        .inner
        .adopt()
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.observation.sandbox.id.as_ref() == Some(&rows[0].sandbox_id))
        .unwrap();
    x.faults().reads.hold(Read::Sandbox, true);
    end(&x, &rows[0]).await;
    x.runtime.inner.oob_delete(&sref(&rows[0])).unwrap();
    let lookup_held = until(|| x.faults().reads.waiting(Read::Sandbox) > 0).await;
    let old_key = lock(&e.registry)
        .targets
        .get(&key)
        .map(Target::verification_key);
    e.publish_discovery(publication);
    let same_key = lock(&e.registry)
        .targets
        .get(&key)
        .map(Target::verification_key)
        == old_key;
    x.stop(StopScope::Agent(rows[1].agent_id), 208);
    let progressed =
        until(|| !ids(&x, M::Stop).is_empty()).await && x.faults().reads.waiting(Read::Sandbox) > 0;
    // Prevent a later fresh absence read from obscuring the stale-publication oracle.
    x.runtime.block(M::GetAgent, None);
    x.faults().reads.hold(Read::Sandbox, false);
    ticks(10).await;
    let survived = lock(&e.registry).targets.contains_key(&key);
    drain(&x).await;
    assert!(
        lookup_held && same_key && progressed && survived,
        "unchanged verification key is insufficient: publication revision must invalidate lookup"
    );
}

#[tokio::test(start_paused = true)]
async fn rtm_011_live_unknown_debt_and_late_create_remain_tracked() {
    // contract: RTM-011
    // contract: RTM-003
    let (x, rows) = mapped(&["live", "unknown", "debt"]).await;
    let e = actor(&x);
    let keys: Vec<_> = rows.iter().map(|r| Identity::mapped(r).key()).collect();
    // A live map protects an absent runtime target.
    x.runtime.inner.oob_delete(&sref(&rows[0])).unwrap();
    // An ended map cannot retire on an unknown GetAgent answer.
    end(&x, &rows[1]).await;
    x.runtime.block(M::GetAgent, Some(&keys[1]));
    // Genuine issued Stop owns job/debt after its cause is released.
    x.runtime.hold_stop_answers(true);
    x.stop(StopScope::Agent(rows[2].agent_id), 209);
    let issued = until(|| x.runtime.waiting(M::Stop) == 1).await;
    x.release(StopScope::Agent(rows[2].agent_id));
    end(&x, &rows[2]).await;
    x.runtime.inner.oob_delete(&sref(&rows[2])).unwrap();
    ticks(220).await;
    let protected = keys
        .iter()
        .all(|key| lock(&e.registry).targets.contains_key(key));
    let pending = !clean(&e);
    x.runtime.hold_stop_answers(false);
    let settled = until(|| clean(&e)).await;
    x.stop(StopScope::Agent(rows[0].agent_id), 210);
    end(&x, &rows[0]).await;
    ticks(220).await;
    let cause_protected = clean(&e)
        && e.cause(rows[0].agent_id).is_some()
        && lock(&e.registry).targets.contains_key(&keys[0]);
    x.release(StopScope::Agent(rows[0].agent_id));
    // Exercise the actual executor publication protocol around a late raw Create.
    let a = x.row(rows[0].agent_id).await.agent;
    let mut deployment = deployment(&a);
    deployment.generation = fort_core::Generation::new(2).unwrap();
    let op = OpId::from_random([92; 16]);
    let name = crate::exec::ops::sandbox_name(a.id, deployment.generation).unwrap();
    e.register_create(&deployment, &rows[0].workspace, op, name);
    let created = x
        .runtime
        .create_agent(&deployment, &rows[0].workspace, op)
        .await
        .unwrap();
    e.register_created(&deployment, &rows[0].workspace, op, &created);
    let late_key = format!(
        "{}/{}",
        created.sandbox.workspace.as_str(),
        created.sandbox.name.as_str()
    );
    x.runtime.inner.oob_delete(&created.sandbox).unwrap();
    ticks(220).await;
    let late_retained = lock(&e.registry).targets.contains_key(&late_key);
    x.runtime.release(M::GetAgent, Some(&keys[1]));
    drain(&x).await;
    assert!(issued && pending && protected && settled && cause_protected && late_retained);
}
