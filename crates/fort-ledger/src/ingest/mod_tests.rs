//! The one ingest path no request reaches: `LedgerRecord::new` refusing an `ocsf` record whose
//! `loss` record it accepts (they share stream class, actor kind and time). The record maker is
//! swapped through the crate-private seam; everything else is the real writer over `FakeStore`.

use fort_core::TimestampMs;
use fort_core::ledger::payload::{
    EntryBody, LossCause, OcsfBody, OcsfOrigin, OcsfPayload, Routing,
};
use fort_core::ledger::{
    Hash32, I53, IngestItem, LedgerError, LedgerId, LedgerRecord, OcsfRecord, Seq, StreamRef,
};
use fort_store::repos::LedgerOutboxRepo;
use fort_store::types::LedgerMeta;
use fort_testkit::TestClock;
use fort_testkit::repos::FakeStore;
use sha2::{Digest, Sha256};

use super::*;
use crate::keys::LedgerKey;
use crate::writer::WriterDeps;

const T0: TimestampMs = TimestampMs::from_millis(1_792_659_600_000);

fn body(uid: &str) -> String {
    format!(
        r#"{{"metadata":{{"uid":"{uid}"}},"class_uid":4002,"activity_id":1,"severity_id":1,"time":1}}"#
    )
}

fn ocsf(uid: &str) -> IngestItem {
    IngestItem::Ocsf(OcsfRecord {
        origin: OcsfOrigin::Supervisor,
        sandbox_id: None,
        sandbox_id_source: Routing::NoSandbox,
        sandbox_name: None,
        metadata_uid: uid.to_owned(),
        class_uid: 4002,
        activity_id: 1,
        severity_id: 1,
        time_ms: I53::new(1).unwrap(),
        observed_ms: I53::new(1).unwrap(),
        body: OcsfBody(body(uid)),
    })
}

/// Refuses the `ocsf` record of uid `bad`, as `LedgerRecord::new` would a record it cannot seal.
fn refuse_bad(
    stream: StreamRef,
    ts: TimestampMs,
    p: OcsfPayload,
) -> Result<LedgerRecord, LedgerError> {
    if p.metadata_uid == "bad" {
        return Err(LedgerError::Invalid("refused by the test"));
    }
    job::make_ocsf(stream, ts, p)
}

async fn ingest_over(store: &Arc<FakeStore>) -> LedgerIngest {
    let meta = LedgerMeta {
        ledger_id: LedgerId::parse_upper("01JB2K00000000000000000001").unwrap(),
        epoch: 1,
        created_at: T0,
    };
    store.init_meta(&meta).await.unwrap();
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(T0));
    let config = LedgerConfig::default();
    let writer = LedgerWriter::start(WriterDeps {
        ledger: Arc::clone(store) as Arc<dyn LedgerRepo>,
        outbox: Arc::clone(store) as Arc<dyn LedgerOutboxRepo>,
        clock: Arc::clone(&clock),
        key: Arc::new(LedgerKey::from_seed(&[7; 32]).unwrap()),
        config: config.clone(),
    })
    .await
    .unwrap();
    LedgerIngest::new(IngestDeps {
        writer,
        ledger: Arc::clone(store) as Arc<dyn LedgerRepo>,
        index: Arc::new(SandboxIndex::new()),
        clock,
        config: IngestConfig::from_config(&config),
    })
}

#[tokio::test(start_paused = true)]
async fn ingest_bad_record_releases_claim() {
    // contract: LED-011 — a record the ledger refuses becomes `loss` in the same all-or-nothing
    // job, its uid is not marked seen, and the request is acknowledged after the commit.
    let store = Arc::new(FakeStore::new());
    let ingest = ingest_over(&store).await.with_make_ocsf(refuse_bad);
    let batch = IngestBatch {
        items: vec![ocsf("good1"), ocsf("bad"), ocsf("good2")],
    };
    let ack = ingest.ingest(batch).await.unwrap();
    assert_eq!(
        ack,
        IngestAck {
            committed: 3,
            duplicates: 0
        }
    );
    let uids = ["good1", "bad", "good2"].map(str::to_owned);
    let seen = store.ocsf_seen(&uids).await.unwrap();
    assert_eq!(seen, ["good1".to_owned(), "good2".to_owned()]);
    assert!(ingest.dedupe.holder("bad").is_none());
    assert!(!ingest.dedupe.cached("bad"));
    let max = Seq::new(Seq::MAX).unwrap();
    let entries = store
        .range(&StreamRef::Gateway.id(), Seq::FIRST, max)
        .await
        .unwrap();
    let kinds: Vec<_> = entries.iter().map(|e| e.core.body.kind()).collect();
    assert_eq!(kinds.len(), 3);
    let loss = entries
        .iter()
        .find_map(|e| match &e.core.body {
            EntryBody::Loss(p) => Some(p.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(loss.cause, LossCause::Malformed);
    assert_eq!(loss.dropped.get(), 1);
    let sample = Hash32::from_bytes(Sha256::digest(body("bad").as_bytes()).into());
    assert_eq!(loss.sample_sha256, Some(sample));
    // The loss sits where the refused record was, between the two `ocsf` entries.
    assert!(matches!(entries[1].core.body, EntryBody::Loss(_)));
    // The uid is free: a resend that the ledger accepts is stored.
    let ok = ingest
        .with_make_ocsf(job::make_ocsf)
        .ingest(IngestBatch {
            items: vec![ocsf("bad")],
        })
        .await
        .unwrap();
    assert_eq!(ok.committed, 1);
}
