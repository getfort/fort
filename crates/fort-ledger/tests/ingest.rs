//! `LedgerIngest` over the real writer (M06d): acknowledgement only after commit (LED-011),
//! claims released on every refusal, the full byte charge and the over-budget conversion (D11),
//! and fail-closed store errors (ENF-011).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::payload::{
    EntryBody, LossCause, LossPayload, LossSource, OcsfBody, OcsfOrigin, Routing,
};
use fort_core::ledger::{
    EvidenceIngest, Hash32, I53, IngestAck, IngestBatch, IngestError, IngestItem, OcsfRecord,
    SealedEntry, StreamRef, U53,
};
use fort_core::provider::{ProviderHostLookup, ProviderName};
use fort_core::runtime::SandboxIndex;
use fort_core::runtime::SandboxName;
use fort_core::{AgentId, Clock, Generation, SandboxId};
use fort_ledger::ingest::{IngestConfig, IngestDeps, LedgerIngest};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use sha2::{Digest, Sha256};
use support::{Rig, cfg};
use tokio::time::Instant;

const LONG: Duration = Duration::from_mins(1);

/// An OCSF body of exactly `len` bytes (at least the fixed fields' length).
fn body(uid: &str, len: usize) -> String {
    let head = format!(
        r#"{{"metadata":{{"uid":"{uid}"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":1,"pad":""#
    );
    let pad = len.saturating_sub(head.len() + 2);
    format!("{head}{}\"}}", "x".repeat(pad))
}

fn ocsf_of(uid: &str, len: usize) -> IngestItem {
    IngestItem::Ocsf(OcsfRecord {
        origin: OcsfOrigin::Gateway,
        sandbox_id: None,
        sandbox_id_source: Routing::NoSandbox,
        sandbox_name: None,
        metadata_uid: uid.to_owned(),
        class_uid: 4002,
        activity_id: 1,
        severity_id: 1,
        time_ms: I53::new(1).unwrap(),
        observed_ms: I53::new(1).unwrap(),
        body: OcsfBody(body(uid, len)),
    })
}

fn ocsf(uid: &str) -> IngestItem {
    ocsf_of(uid, 0)
}

fn gap(dropped: u64) -> IngestItem {
    IngestItem::Gap {
        origin: OcsfOrigin::Gateway,
        sandbox_id: None,
        gateway_name: None,
        dropped: U53::new(dropped).unwrap(),
        since_unix_ms: None,
    }
}

fn batch(uids: &[&str]) -> IngestBatch {
    IngestBatch {
        items: uids.iter().map(|u| ocsf(u)).collect(),
    }
}

fn sha(s: &str) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(s.as_bytes()).into())
}

fn ingest_with(r: &Rig, commit_wait: Duration) -> Arc<LedgerIngest> {
    let mut config = IngestConfig::from_config(&r.cfg);
    config.commit_wait = commit_wait;
    Arc::new(LedgerIngest::new(IngestDeps {
        writer: r.writer.clone(),
        ledger: Arc::clone(&r.repo) as Arc<dyn LedgerRepo>,
        index: Arc::new(SandboxIndex::new()),
        clock: Arc::new(r.clock.clone()) as Arc<dyn Clock>,
        config,
    }))
}

fn spawn(
    ing: &Arc<LedgerIngest>,
    b: IngestBatch,
) -> tokio::task::JoinHandle<Result<IngestAck, IngestError>> {
    let ing = Arc::clone(ing);
    tokio::spawn(async move { ing.ingest(b).await })
}

/// Waits until `n` jobs are queued and unanswered; fails rather than hangs.
async fn until_in_flight(ing: &LedgerIngest, n: u64) {
    let c = ing.counters();
    let wait = async {
        while c.jobs_in_flight.load(Ordering::SeqCst) != n {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(LONG, wait).await.unwrap();
}

/// Waits until the writer is blocked in the paused store; fails rather than hangs.
async fn until_blocked(r: &Rig) {
    tokio::time::timeout(LONG, r.repo.until_blocked())
        .await
        .unwrap();
}

async fn gateway(r: &Rig) -> Vec<SealedEntry> {
    r.repo.entries(&StreamRef::Gateway.id()).await
}

fn losses(entries: &[SealedEntry]) -> Vec<LossPayload> {
    entries
        .iter()
        .filter_map(|e| match &e.core.body {
            EntryBody::Loss(p) => Some(p.clone()),
            _ => None,
        })
        .collect()
}

fn ocsf_uids(entries: &[SealedEntry]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|e| match &e.core.body {
            EntryBody::Ocsf(p) => Some(p.metadata_uid.clone()),
            _ => None,
        })
        .collect()
}

async fn seen(r: &Rig, uids: &[&str]) -> Vec<String> {
    let uids: Vec<String> = uids.iter().map(|u| (*u).to_owned()).collect();
    r.repo.ocsf_seen(&uids).await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn ingest_ack_after_commit() {
    // contract: LED-011 — no acknowledgement before the commit; once committed, a resend is
    // all duplicates.
    let r = Rig::new(cfg()).await;
    let ing = ingest_with(&r, Duration::from_millis(300));
    r.repo.pause();
    let err = ing.ingest(batch(&["a", "b", "c"])).await.unwrap_err();
    assert_eq!(err, IngestError::Timeout);
    assert!(gateway(&r).await.is_empty());
    r.repo.resume();
    until_in_flight(&ing, 0).await;
    assert_eq!(ocsf_uids(&gateway(&r).await), ["a", "b", "c"]);
    let ack = ing.ingest(batch(&["a", "b", "c"])).await.unwrap();
    assert_eq!(
        ack,
        IngestAck {
            committed: 0,
            duplicates: 3
        }
    );
    assert_eq!(ing.counters().duplicates.load(Ordering::SeqCst), 3);
    assert_eq!(gateway(&r).await.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn ingest_retry_waits_for_queued_job() {
    // contract: LED-004 — a retry sent while the first copy is queued waits for it, and the
    // records are committed once.
    let r = Rig::new(cfg()).await;
    let ing = ingest_with(&r, LONG);
    r.repo.pause();
    let first = spawn(&ing, batch(&["a", "b"]));
    until_blocked(&r).await;
    let retry = spawn(&ing, batch(&["b", "a", "b"]));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!retry.is_finished());
    r.repo.resume();
    assert_eq!(first.await.unwrap().unwrap().committed, 2);
    let again = retry.await.unwrap().unwrap();
    assert_eq!(
        again,
        IngestAck {
            committed: 0,
            duplicates: 3
        }
    );
    assert_eq!(ocsf_uids(&gateway(&r).await), ["a", "b"]);
}

#[tokio::test(start_paused = true)]
async fn ingest_refused_job_releases_claims() {
    // contract: LED-013 — a full ingest queue refuses with `Busy` and frees the claims, so the
    // retry commits at once instead of waiting out the deadline.
    let mut c = cfg();
    c.ingest_queue_requests = 1;
    let r = Rig::new(c).await;
    let ing = ingest_with(&r, LONG);
    r.repo.pause();
    let r0 = spawn(&ing, batch(&["a"]));
    until_blocked(&r).await;
    let r1 = spawn(&ing, batch(&["b"]));
    until_in_flight(&ing, 2).await;
    let err = ing.ingest(batch(&["c"])).await.unwrap_err();
    assert_eq!(err, IngestError::Busy);
    r.repo.resume();
    r0.await.unwrap().unwrap();
    r1.await.unwrap().unwrap();
    let start = Instant::now();
    assert_eq!(ing.ingest(batch(&["c"])).await.unwrap().committed, 1);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert_eq!(ocsf_uids(&gateway(&r).await), ["a", "b", "c"]);
}

#[tokio::test(start_paused = true)]
async fn ingest_dropped_request_resolves_once() {
    // contract: LED-011 — a request dropped after its job was queued still has the job
    // completed by its collector: a retry is a duplicate, stored once.
    let r = Rig::new(cfg()).await;
    let ing = ingest_with(&r, LONG);
    r.repo.pause();
    let gone = spawn(&ing, batch(&["a"]));
    until_blocked(&r).await;
    until_in_flight(&ing, 1).await;
    gone.abort();
    assert!(gone.await.unwrap_err().is_cancelled());
    r.repo.resume();
    until_in_flight(&ing, 0).await;
    let ack = ing.ingest(batch(&["a"])).await.unwrap();
    assert_eq!((ack.committed, ack.duplicates), (0, 1));
    assert_eq!(ocsf_uids(&gateway(&r).await), ["a"]);
}

#[tokio::test(start_paused = true)]
async fn ingest_lookup_error_unavailable() {
    // contract: ENF-011 — a store error on the dedupe look-up fails the request closed, with
    // nothing claimed or queued.
    let r = Rig::new(cfg()).await;
    let ing = ingest_with(&r, LONG);
    r.repo.store.fail_next(StoreError::Io);
    let err = ing.ingest(batch(&["a"])).await.unwrap_err();
    assert_eq!(err, IngestError::Unavailable);
    assert_eq!(ing.counters().jobs_in_flight.load(Ordering::SeqCst), 0);
    assert!(gateway(&r).await.is_empty());
    assert_eq!(ing.ingest(batch(&["a"])).await.unwrap().committed, 1);
}

#[tokio::test(start_paused = true)]
async fn ingest_writer_closed_unavailable() {
    // contract: ENF-011 — a closed writer refuses the job; the request is `Unavailable`, never Ok.
    let r = Rig::new(cfg()).await;
    let ing = ingest_with(&r, LONG);
    r.writer.close().await;
    let err = ing.ingest(batch(&["a"])).await.unwrap_err();
    assert_eq!(err, IngestError::Unavailable);
    let gaps = IngestBatch {
        items: vec![gap(3)],
    };
    assert_eq!(ing.ingest(gaps).await, Err(IngestError::Unavailable));
    assert!(gateway(&r).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn ingest_over_budget_becomes_loss() {
    // contract: LED-011 — a request whose job could never fit the byte budget is stored as
    // exact `oversized` loss, acknowledged only after that commit; its uids stay unseen.
    let mut c = cfg();
    c.ingest_queue_max_bytes = 8 * 1024;
    let r = Rig::new(c).await;
    let ing = ingest_with(&r, LONG);
    let uids: Vec<String> = (0..20).map(|i| format!("u{i:02}")).collect();
    let mut items: Vec<_> = uids.iter().map(|u| ocsf_of(u, 1024)).collect();
    items.push(gap(7));
    r.repo.pause();
    let task = spawn(&ing, IngestBatch { items });
    until_blocked(&r).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!task.is_finished());
    r.repo.resume();
    assert_eq!(task.await.unwrap().unwrap().committed, 2);
    let entries = gateway(&r).await;
    assert!(ocsf_uids(&entries).is_empty());
    let loss = losses(&entries);
    assert_eq!(loss.len(), 2);
    assert_eq!(loss[0].source, LossSource::FortIngest);
    assert_eq!(loss[0].cause, LossCause::Oversized);
    assert_eq!(loss[0].dropped.get(), 20);
    assert_eq!(loss[0].sample_sha256, Some(sha(&body("u00", 1024))));
    assert_eq!(loss[1].cause, LossCause::OpenshellReported);
    assert_eq!(loss[1].dropped.get(), 7);
    let refs: Vec<&str> = uids.iter().map(String::as_str).collect();
    assert!(seen(&r, &refs).await.is_empty());
    assert_eq!(ing.counters().rejected_records.load(Ordering::SeqCst), 20);
    // Resent in batches under the budget, every record is stored.
    for chunk in uids.chunks(4) {
        let items = chunk.iter().map(|u| ocsf_of(u, 1024)).collect();
        let ack = ing.ingest(IngestBatch { items }).await.unwrap();
        assert_eq!(ack.committed, 4);
    }
    assert_eq!(ocsf_uids(&gateway(&r).await), uids);
}

#[tokio::test(start_paused = true)]
async fn ingest_charge_is_full() {
    // contract: LED-013 — a job takes its full charge from the ingest budget: a job of exactly
    // the budget fills it, and one byte more becomes loss.
    let len = 1000;
    let budget = 2 * (len + 512);
    let mut c = cfg();
    c.ingest_queue_max_bytes = budget;
    let r = Rig::new(c).await;
    let ing = ingest_with(&r, LONG);
    let len = usize::try_from(len).unwrap();
    r.repo.pause();
    let full = IngestBatch {
        items: vec![ocsf_of("a", len), ocsf_of("b", len)],
    };
    let first = spawn(&ing, full);
    until_blocked(&r).await;
    let one = ing.ingest(batch(&["c"])).await.unwrap_err();
    assert_eq!(one, IngestError::Busy);
    r.repo.resume();
    assert_eq!(first.await.unwrap().unwrap().committed, 2);
    let over = IngestBatch {
        items: vec![ocsf_of("d", len), ocsf_of("e", len + 1)],
    };
    assert_eq!(ing.ingest(over).await.unwrap().committed, 1);
    let entries = gateway(&r).await;
    assert_eq!(ocsf_uids(&entries), ["a", "b"]);
    let loss = losses(&entries);
    assert_eq!(
        (loss[0].cause, loss[0].dropped.get()),
        (LossCause::Oversized, 2)
    );
    assert_eq!(ing.ingest(batch(&["c"])).await.unwrap().committed, 1);
}

#[tokio::test(start_paused = true)]
async fn ingest_loss_only_over_budget_busy() {
    // contract: LED-011 — a job of loss alone that still exceeds the budget is refused (`Busy`,
    // retried), never admitted over the bound and never acknowledged.
    let mut c = cfg();
    c.ingest_queue_max_bytes = 1024;
    let r = Rig::new(c).await;
    let ing = ingest_with(&r, LONG);
    let items = (1..=5).map(gap).collect();
    let err = ing.ingest(IngestBatch { items }).await.unwrap_err();
    assert_eq!(err, IngestError::Busy);
    assert_eq!(ing.counters().over_budget.load(Ordering::SeqCst), 1);
    assert_eq!(ing.counters().jobs_in_flight.load(Ordering::SeqCst), 0);
    assert!(gateway(&r).await.is_empty());
}

/// Owns `api.openai.com` for every agent.
struct Owns;

impl ProviderHostLookup for Owns {
    fn provider_for(&self, _agent: AgentId, host: &str) -> Option<ProviderName> {
        (host == "api.openai.com").then(|| "openai-main".parse().unwrap())
    }
}

fn from_sandbox(uid: &str) -> IngestItem {
    let body = format!(
        r#"{{"metadata":{{"uid":"{uid}"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":1,"dst_endpoint":{{"hostname":"api.openai.com"}}}}"#
    );
    IngestItem::Ocsf(OcsfRecord {
        origin: OcsfOrigin::Supervisor,
        sandbox_id: Some(SandboxId::new("sb-a").unwrap()),
        sandbox_id_source: Routing::RecordAttribute,
        sandbox_name: None,
        metadata_uid: uid.to_owned(),
        class_uid: 4002,
        activity_id: 1,
        severity_id: 1,
        time_ms: I53::new(1).unwrap(),
        observed_ms: I53::new(1).unwrap(),
        body: OcsfBody(body),
    })
}

#[tokio::test(start_paused = true)]
async fn ingest_with_provider_hosts_fills_the_agent_entry() {
    // contract: LED-004 — through the real writer, an agent's entry carries `summary.provider`
    // when the lookup is injected with `with_provider_hosts`, and not when it is not.
    let r = Rig::new(cfg()).await;
    let agent = AgentId::parse_upper("01JB2K00000000000000000001").unwrap();
    let index = Arc::new(SandboxIndex::new());
    let name = SandboxName::new("sba").unwrap();
    index.insert(
        SandboxId::new("sb-a").unwrap(),
        name,
        agent,
        Generation::new(1).unwrap(),
    );
    let over = |index: &Arc<SandboxIndex>| {
        LedgerIngest::new(IngestDeps {
            writer: r.writer.clone(),
            ledger: Arc::clone(&r.repo) as Arc<dyn LedgerRepo>,
            index: Arc::clone(index),
            clock: Arc::new(r.clock.clone()) as Arc<dyn Clock>,
            config: IngestConfig::from_config(&r.cfg),
        })
    };
    let batch = |uid| IngestBatch {
        items: vec![from_sandbox(uid)],
    };
    over(&index).ingest(batch("plain")).await.unwrap();
    let with = over(&index).with_provider_hosts(Arc::new(Owns));
    with.ingest(batch("named")).await.unwrap();
    let providers: Vec<(String, Option<String>)> = r
        .repo
        .entries(&StreamRef::Agent(agent).id())
        .await
        .into_iter()
        .filter_map(|e| match e.core.body {
            EntryBody::Ocsf(p) => Some((p.metadata_uid, p.summary.provider)),
            _ => None,
        })
        .collect();
    assert_eq!(
        providers,
        [
            ("plain".to_owned(), None),
            ("named".to_owned(), Some("openai-main".to_owned()))
        ]
    );
}
