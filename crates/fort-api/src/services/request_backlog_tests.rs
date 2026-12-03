//! The outage backlog's writer (API-007, owner decisions 2 and 5 on #166): it overwrites the
//! call's own pending row, keeps an entry while the store still fails, lets another request's
//! row win, and drops an entry past its 24 h on its clock; each drop is logged.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::{Clock as _, SystemClock, TimestampMs};
use fort_store::repos::ApiRequestRepo as _;
use serde_json::Value;

use super::agent_control_tests::stop_as;
use super::agent_keyed::{self as keyed, RELEASE_AGENT, STOP_AGENT};
use super::apply_tests::{eventually, key};
use super::test_control::{Fault, Req, control, release};

/// The log lines written while it is installed.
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

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

// contract: API-007
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "the writer's three outcomes, in order"
)]
async fn api_007_writer_overwrites_own_pending_row() {
    // contract: API-007
    let logs = Logs::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let c = control().await;
    let (a1, a2, b1) = (
        c.id("alpha", "a1").await,
        c.id("alpha", "a2").await,
        c.id("beta", "b1").await,
    );
    // The reserve commits, then the store fails: the call's finish and the writer's first pass.
    let rid = key();
    c.requests.on(Req::Finish, 0, Fault::Fail);
    c.requests.on(Req::Finish, 1, Fault::Fail);
    stop_as(&c, a1, &rid).await.unwrap();
    assert!(c.row(&rid).await.unwrap().is_pending());
    c.backlog.flush().await;
    assert_eq!(c.backlog.held_count(), 1, "kept while the store fails");
    // The writer's next pass replaces our pending row with the answer.
    let writer = c.backlog.spawn_writer(Duration::from_millis(10));
    eventually(|| c.backlog.held_count() == 0).await;
    writer.abort();
    let row = c.row(&rid).await.unwrap();
    assert_eq!(row.method, STOP_AGENT);
    let answer: Value = serde_json::from_str(&row.result_json).unwrap();
    assert_eq!(answer["persisted"], Value::Bool(true));
    assert!(answer["stop_id"].as_str().is_some_and(|s| !s.is_empty()));
    // Another request's row holds the id by the time the writer runs: that row wins.
    c.requests.down(Some(Fault::Fail));
    let r2 = key();
    stop_as(&c, a2, &r2).await.unwrap();
    c.requests.down(None);
    let theirs = keyed::key(r2.parse().unwrap(), RELEASE_AGENT, &release(a2, &r2), |m| {
        m.request_id.clear();
    });
    let now = SystemClock.now();
    let since = TimestampMs::from_millis(0);
    c.w.store
        .finish(&theirs, r#"{"released":1}"#, now, since)
        .await
        .unwrap();
    c.backlog.flush().await;
    assert_eq!(c.backlog.held_count(), 0);
    let row = c.row(&r2).await.unwrap();
    assert_eq!(
        (row.method.as_str(), row.result_json.as_str()),
        (RELEASE_AGENT, r#"{"released":1}"#)
    );
    let text = logs.text();
    assert!(
        text.contains("already recorded by another request") && text.contains(&r2),
        "{text}"
    );
    // An entry past its 24 h on the writer's clock is dropped, never written.
    c.requests.down(Some(Fault::Fail));
    let r3 = key();
    stop_as(&c, b1, &r3).await.unwrap();
    c.requests.down(None);
    c.clock.advance(Duration::from_hours(25));
    c.backlog.flush().await;
    assert_eq!((c.backlog.held_count(), c.row(&r3).await), (0, None));
    let text = logs.text();
    assert!(
        text.contains("expired unwritten") && text.contains(&r3),
        "{text}"
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_finished_answer_retires_the_held_one() {
    // contract: API-007
    // Gate 3 on #166: a retry records a replacement stop with `finish` while an older answer for
    // the same request is still held. The held one is retired, so neither `get` nor the writer
    // can bring the older answer back.
    use fort_core::runtime::OpId;
    use fort_store::types::RequestKey;
    use fort_testkit::repos::FakeStore;

    use super::request_backlog::{Held, RequestBacklog};

    let store = Arc::new(FakeStore::new());
    let backlog = RequestBacklog::new(store.clone(), Arc::new(SystemClock));
    let key = RequestKey {
        request_id: OpId::from_random([4; 16]),
        method: STOP_AGENT,
        fingerprint: [2; 32],
        key_id: "sha256".into(),
    };
    let now = SystemClock.now();
    let since = TimestampMs::from_millis(now.as_millis() - 60_000);
    let (old, new) = (r#"{"stop_id":"s0"}"#, r#"{"stop_id":"s1"}"#);
    assert!(backlog.hold(Held {
        key: key.clone(),
        result_json: old.to_owned(),
        created_at: now,
    }));
    backlog.finish(&key, new, now, since).await.unwrap();
    assert_eq!(backlog.held_count(), 0, "the older answer is retired");
    let got = backlog.get(&key.request_id, since).await.unwrap().unwrap();
    assert_eq!(got.result_json, new);
    backlog.flush().await;
    let row = store.get(&key.request_id, since).await.unwrap().unwrap();
    assert_eq!(row.result_json, new, "the writer never restores it");
}
