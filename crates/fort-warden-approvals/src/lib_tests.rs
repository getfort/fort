use std::sync::Arc;

use fort_core::approval::GrantKey;
use fort_core::approval::{StopSwitch, StopTarget, StopVia};
use fort_core::mcp::{CanonicalCall, GrantHash};
use fort_core::runtime::ReconcileTrigger;
use fort_core::{ActorRef, AgentId, DecisionId, Generation, SystemClock, TimestampMs};

use super::*;

struct Quiet;
impl ReconcileTrigger for Quiet {
    fn enqueue(&self, _: AgentId) {}
}

struct NoAsk;
impl CurrentAsk for NoAsk {
    fn ask_options(&self, _: AgentId, _: Generation, _: &CanonicalCall) -> CurrentAskResult {
        CurrentAskResult::NoAsk
    }
}

fn book() -> Arc<ApprovalBook> {
    crate::book::test_store::Rig::new(fort_config::approvals::ApprovalsConfig::default()).book
}

const AGENT: &str = "01JBB3X7K2M9Q4R8S6T0V1W2Y3";

#[test]
fn probe_decider_is_handed_out_once() {
    let b = book();
    assert!(b.take_probe_decider().is_some());
    assert!(b.take_probe_decider().is_none());
}

#[tokio::test]
async fn probe_decider_works_only_on_its_own_book() {
    let (a, b) = (book(), book());
    let d = a.take_probe_decider().unwrap();
    let id = AGENT.parse().unwrap();
    let now = TimestampMs::from_millis(0);
    let other = b.decide_probe(&d, id, now).await;
    assert!(matches!(
        other,
        Err(BookError::Ineligible(Ineligibility::NotProbe))
    ));
}

#[tokio::test]
async fn empty_book_finds_nothing_and_has_nothing_to_rebase_or_sweep() {
    let (b, now) = (book(), TimestampMs::from_millis(0));
    let agent: AgentId = AGENT.parse().unwrap();
    let key = GrantKey {
        agent_id: agent,
        generation: Generation::FIRST,
        grant_hash: GrantHash::from_bytes([0; 32]),
    };
    assert_eq!(b.lookup_grant(&key, now), None);
    assert_eq!(b.declined(&key, now), None);
    let did: DecisionId = AGENT.parse().unwrap();
    assert!(matches!(
        b.consume_all(&[], did, now).await,
        Err(BookError::Internal)
    ));
    assert_eq!(b.rebuild(now).await.unwrap(), RebuildReport::default());
    assert_eq!(
        b.rebase(&NoAsk, now).await.unwrap(),
        RebaseReport::default()
    );
    assert_eq!(b.sweep(now).await.unwrap(), SweepReport::default());
    let d = b.take_probe_decider().unwrap();
    let id = AGENT.parse().unwrap();
    assert!(matches!(
        b.decide_probe(&d, id, now).await,
        Err(BookError::Store(fort_store::StoreError::NotFound))
    ));
}

#[tokio::test]
async fn stop_switch_counts_everyone_stopped_until_loaded() {
    let stops = Stops::new(StopsDeps {
        book: book(),
        stop_repo: Arc::new(crate::stop::test_store::MemStops::default()),
        agents: Arc::new(crate::stop::test_store::Directory::default()),
        reconcile: Arc::new(Quiet),
        clock: Arc::new(SystemClock),
    });
    let agent: AgentId = AGENT.parse().unwrap();
    assert!(stops.snapshot().is_none());
    assert_eq!(
        stops.is_stopped(agent),
        Some(fort_core::approval::StopScope::All)
    );
    let by = ActorRef::system();
    assert!(
        stops
            .stop(StopTarget::All, &by, StopVia::Api, None)
            .await
            .is_err()
    );
    assert!(stops.release(StopTarget::All, &by, None).await.is_err());
    assert!(stops.subscribe().try_recv().is_err());
}
