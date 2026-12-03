//! A pending periodic observation must not invalidate an unchanged Stop capability.
use super::super::registry::Target;
use super::*;
use fort_core::SandboxId;
use fort_core::runtime::SandboxObservation;
use fort_store::types::StopJournal;
use fort_testkit::runtime::Call;
use std::collections::HashSet;
use support::ledger_fault::LedgerFault;

#[tokio::test(start_paused = true)]
async fn stp_006_thirty_slow_periodic_reads_preserve_original_stop_within_five_seconds() {
    // contract: STP-006
    // contract: RTM-011
    let (x, rows, ledger) = slow_workload().await;
    let e = actor(&x);
    let deadline = Instant::now() + FIVE_S;
    x.stop(StopScope::All, 301);
    let overlap = held_periodic_overlap(&x, &e, &rows, &ledger).await;
    let requests = ledger.attempts();
    ledger.hold(false);
    let timely = raw_targets_by(&x, deadline).await;
    let settled = until(|| clean(&e)).await;
    let mut journals = Vec::new();
    for record in requests {
        if let EntryBody::AgentStopRequested(request) = record.body() {
            journals.push(x.w.deps.ops.stop_journal(request.op_id).await.unwrap());
        }
    }
    let calls = x.runtime.inner.calls().writes();
    let not_issued = journals
        .iter()
        .flatten()
        .filter(|j| {
            j.settlement
                .as_ref()
                .is_some_and(|s| matches!(s.basis, StopSettlementBasis::NotIssued { .. }))
        })
        .count();
    drain(&x).await;
    assert!(
        overlap && settled,
        "positively observed periodic reads; owned journals settle"
    );
    assert_eq!(
        not_issued,
        0,
        "original capability refused during pending read; actual five-second targets={}/30",
        timely.len()
    );
    for row in &rows {
        assert!(
            timely.contains(&Identity::mapped(row).key()),
            "each target has its own five-second bound"
        );
    }
    assert_originals(&x, &rows, journals, &calls);
}

async fn slow_workload() -> (ExecWorld, Vec<SandboxRecord>, Arc<LedgerFault>) {
    let names: Vec<_> = (0..30).map(|n| format!("worker{n}")).collect();
    let refs: Vec<_> = names.iter().map(String::as_str).collect();
    let mut x = ExecWorld::flaky();
    let (agents, handle) = x.running(&refs).await;
    let mut rows = Vec::new();
    for agent in agents {
        rows.push(x.live(agent.id).await);
    }
    x.prepare_restart(handle).await;
    let ledger = Arc::new(LedgerFault::new(x.ledger.clone(), "agent_stop_requested"));
    ledger.hold(true);
    x.w.deps.ledger = ledger.clone();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    x.runtime.delay_get_agent(Duration::from_millis(300));
    (x, rows, ledger)
}

async fn held_periodic_overlap(
    x: &ExecWorld,
    e: &Enforcer,
    rows: &[SandboxRecord],
    ledger: &LedgerFault,
) -> bool {
    let held = until(|| ledger.attempts().len() == rows.len()).await;
    let before: Vec<_> = rows
        .iter()
        .map(|row| {
            let key = Identity::mapped(row).key();
            let count = reads(x, &key);
            (key, count)
        })
        .collect();
    let periodic = until(|| {
        let registry = lock(&e.registry);
        before.iter().all(|(key, count)| {
            reads(x, key) > *count
                && registry
                    .targets
                    .get(key)
                    .is_some_and(|t| t.reading.is_some())
        }) && x.runtime.waiting(M::GetAgent) >= rows.len()
    })
    .await;
    held && periodic
}

async fn raw_targets_by(x: &ExecWorld, deadline: Instant) -> HashSet<String> {
    let mut targets = HashSet::new();
    while Instant::now() <= deadline {
        for call in x.runtime.inner.calls().writes() {
            if call.method == M::Stop {
                targets.insert(call.target);
            }
        }
        if targets.len() == 30 {
            break;
        }
        ticks(1).await;
    }
    targets
}

fn assert_originals(
    x: &ExecWorld,
    rows: &[SandboxRecord],
    journals: Vec<Option<StopJournal>>,
    calls: &[Call],
) {
    assert_eq!(journals.len(), rows.len());
    let mut ids = HashSet::<SandboxId>::new();
    for journal in journals.into_iter().flatten() {
        assert!(
            ids.insert(assert_original(x, rows, journal, calls)),
            "one original op per sandbox"
        );
    }
    assert_eq!(ids.len(), rows.len());
}

fn assert_original(
    x: &ExecWorld,
    rows: &[SandboxRecord],
    journal: StopJournal,
    calls: &[Call],
) -> SandboxId {
    let context = journal.context.unwrap();
    let row = rows
        .iter()
        .find(|r| context.target.sandbox == sref(r))
        .unwrap();
    assert_eq!(context.target.agent, row.agent_id);
    assert_eq!(context.target.generation, row.generation);
    assert_eq!(journal.op.state, OpState::Succeeded);
    assert_eq!(
        journal.settlement.unwrap().basis,
        StopSettlementBasis::RpcReturned
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.method == M::Stop && c.op == Some(journal.op.id))
            .count(),
        1
    );
    assert_eq!(
        x.bodies(StreamRef::Agent(row.agent_id))
            .iter()
            .filter(|body| matches!(body, EntryBody::AgentStopped(s) if s.op_id == journal.op.id))
            .count(),
        1
    );
    row.sandbox_id.clone()
}

async fn verified_target() -> (Target, SandboxObservation) {
    let (x, rows) = mapped(&["worker"]).await;
    let observed = x
        .runtime
        .inner
        .get_agent(&sref(&rows[0]))
        .await
        .unwrap()
        .unwrap();
    let identity = Identity::mapped(&rows[0]);
    let key = identity.key();
    let mut registry = Registry::default();
    registry.register(identity);
    let mut target = registry.targets.remove(&key).unwrap();
    target.finish_verification(Ok(Some(observed.clone())));
    drain(&x).await;
    (target, observed)
}

#[tokio::test(start_paused = true)]
async fn rtm_003_pending_periodic_read_retains_exact_proof() {
    // contract: RTM-003
    let (mut target, observed) = verified_target().await;
    let key = target.verification_key();
    let read = target.begin_read().unwrap();
    assert_eq!(target.proof, Some(key.clone()));
    assert!(target.complete_read(&read, Ok(Some(observed))));
    assert_eq!(target.proof, Some(key));
}

#[tokio::test(start_paused = true)]
async fn rtm_003_actual_error_or_mismatch_revokes_retained_proof() {
    // contract: RTM-003
    let (mut target, observed) = verified_target().await;
    let mut mismatch = observed.clone();
    mismatch.sandbox.id = Some(SandboxId::new("replacement").unwrap());
    for answer in [
        Err(support::faults::denied("denied")),
        Err(support::faults::unavailable()),
        Ok(Some(mismatch)),
    ] {
        target.finish_verification(Ok(Some(observed.clone())));
        let read = target.begin_read().unwrap();
        assert!(target.complete_read(&read, answer));
        assert!(target.proof.is_none());
    }
}
