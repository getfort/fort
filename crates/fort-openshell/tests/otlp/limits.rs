//! LED-013 through the receiver, and the receiver's limits: gzip, too many records (E3), the
//! slot wait, a closed writer, and no body or token in any log line or status (SEC-002).

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared, LossCause};
use fort_core::ledger::{Actor, LedgerRecord, LedgerUnavailable, StreamRef, TimestampMs};
use fort_testkit::otlp::{RecordSpec, RequestSpec, ocsf_body};
use tonic::Code;

use crate::support::*;

#[tokio::test(flavor = "multi_thread")]
async fn led_013_otlp_flood_keeps_decisions() {
    // contract: LED-013 (a saturated ingest queue refuses OTLP requests, never decisions)
    let h = harness(|o| {
        o.ledger.decision_queue_capacity = 256;
        o.ledger.ingest_queue_requests = 8;
        o.ledger.otlp.durable_ack_timeout_ms = 60_000;
    })
    .await;
    let c = h.client().await.unwrap();
    let send = |uid: String| {
        let mut c = c.clone();
        tokio::spawn(async move { c.send(&records(&[&uid])).await })
    };
    h.store.pause();
    let mut waiting = vec![send("r0".into())];
    tokio::time::timeout(LONG, h.store.until_blocked())
        .await
        .unwrap();
    waiting.extend((1..=8).map(|i| send(format!("r{i}"))));
    let in_flight = &h.ingest_counters.jobs_in_flight;
    until(|| in_flight.load(Ordering::SeqCst) == 9).await;
    let started = Instant::now();
    let refused = send("r9".into()).await.unwrap().unwrap_err();
    assert_eq!(refused.code(), Code::Unavailable);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "refused by the full queue, not a timeout"
    );
    let rc = &h.receiver_counters;
    assert_eq!(rc.ingest_busy.load(Ordering::SeqCst), 1);
    assert_eq!(rc.ingest_timeout.load(Ordering::SeqCst), 0);
    let slots: Vec<_> = (0..256).map(|_| h.writer.try_reserve().unwrap()).collect();
    assert!(matches!(
        h.writer.try_reserve(),
        Err(LedgerUnavailable::QueueFull)
    ));
    let ts = TimestampMs::from_millis(1_792_699_800_000);
    let tickets: Vec<_> = slots
        .into_iter()
        .map(|slot| {
            let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
            slot.record(
                LedgerRecord::new(StreamRef::System, ts, Actor::System {}, None, body, None)
                    .unwrap(),
            )
        })
        .collect();
    h.store.resume();
    for t in tickets {
        t.durable(LONG).await.unwrap();
    }
    for w in waiting {
        assert!(!w.await.unwrap().unwrap().partial_success);
    }
    send("r9".into()).await.unwrap().unwrap();
    let want: Vec<String> = (0..=9).map(|i| format!("r{i}")).collect();
    assert_eq!(ocsf_uids(&h.all_evidence().await), want);
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_accepts_gzip() {
    let h = harness(|_| {}).await;
    let bearer = [format!("Bearer {}", h.token)];
    let mut c = h.client_with(&bearer, true).await.unwrap();
    c.send(&records(&["z1"])).await.unwrap();
    assert_eq!(ocsf_uids(&h.all_evidence().await), ["z1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_too_many_records() {
    let h = harness(|o| o.ledger.otlp.max_records_per_request = 4).await;
    let mut recs: Vec<_> = (0..5)
        .map(|i| RecordSpec::ocsf(ocsf_body(&format!("t{i}"))))
        .collect();
    recs.push(RecordSpec::gap(9, 1));
    let sent = h
        .client()
        .await
        .unwrap()
        .send(&RequestSpec::ocsf(vec![], recs))
        .await
        .unwrap();
    assert!(!sent.partial_success);
    let entries = h.all_evidence().await;
    assert!(ocsf_uids(&entries).is_empty());
    let mut losses: Vec<_> = entries
        .iter()
        .filter_map(loss)
        .map(|l| (l.cause, l.dropped.get()))
        .collect();
    losses.sort_by_key(|l| l.1);
    assert_eq!(
        losses,
        [(LossCause::Oversized, 5), (LossCause::OpenshellReported, 9)]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_slot_wait_unavailable() {
    let h = harness(|o| {
        o.ledger.otlp.max_concurrent_requests = 1;
        o.ledger.otlp.durable_ack_timeout_ms = 5000;
    })
    .await;
    let c = h.client().await.unwrap();
    h.store.pause();
    let mut first = c.clone();
    let first = tokio::spawn(async move { first.send(&records(&["s1"])).await });
    until(|| h.ingest_counters.jobs_in_flight.load(Ordering::SeqCst) == 1).await;
    let started = Instant::now();
    let err = c.clone().send(&records(&["s2"])).await.unwrap_err();
    assert_eq!((err.code(), err.message()), (Code::Unavailable, "too busy"));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(h.receiver_counters.overloaded.load(Ordering::SeqCst), 1);
    h.store.resume();
    first.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_ingest_unavailable() {
    let h = harness(|_| {}).await;
    h.close_writer().await;
    let err = h
        .client()
        .await
        .unwrap()
        .send(&records(&["w1"]))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert_eq!(
        h.receiver_counters
            .ingest_unavailable
            .load(Ordering::SeqCst),
        1
    );
}

/// Every log line, at every level.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn otlp_logs_hold_no_body_or_token() {
    // contract: SEC-002 (no body, attribute value or token in a log line or a status)
    let logs = Logs::default();
    let w = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let h = harness(|_| {}).await;
    let mut statuses = Vec::new();
    let wrong = ["Bearer MARKER-TOKEN".to_owned()];
    let mut bad = h.client_with(&wrong, false).await.unwrap();
    statuses.extend(bad.send(&records(&["k1"])).await.err());
    let mut c = h.client().await.unwrap();
    let marked =
        RecordSpec::ocsf("MARKER-BODY not json").attr("x", crate::support::s("MARKER-ATTR"));
    statuses.extend(
        c.send(&RequestSpec::ocsf(supervisor("sbx-m"), vec![marked]))
            .await
            .err(),
    );
    h.store.fail_seen.store(true, Ordering::SeqCst);
    statuses.extend(c.send(&records(&["MARKER-UID-1"])).await.err());
    h.store.fail_seen.store(false, Ordering::SeqCst);
    h.store.pause();
    statuses.extend(c.send(&records(&["MARKER-UID-2"])).await.err());
    h.store.resume();
    assert_eq!(
        statuses.len(),
        3,
        "bearer, store failure and timeout were refused"
    );
    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("refused"), "the failure paths logged: {text}");
    let said: Vec<String> = statuses.iter().map(|s| format!("{s:?}")).collect();
    for secret in ["MARKER", h.token.as_str()] {
        assert!(!text.contains(secret), "{secret} in the log: {text}");
        assert!(
            said.iter().all(|s| !s.contains(secret)),
            "{secret} in a status: {said:?}"
        );
    }
}
