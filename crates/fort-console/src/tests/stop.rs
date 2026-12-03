//! The listener's stop never waits on the ledger (design/17 §6, M22b): `console_listener
//! {stopped}` is best effort, so a stalled ledger cannot hold up fortd's shutdown.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ledger::{
    CheckpointRef, DurableSink, EntryRef, LedgerError, LedgerRecord, StreamId,
};
use fort_testkit::FakeLedger;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use super::harness::{LIMITS, Opts, world};
use crate::start;

/// The fake ledger, until `stall` is set: then every write waits forever.
struct Stalling {
    inner: Arc<FakeLedger>,
    stall: AtomicBool,
}

#[async_trait]
impl DurableSink for Stalling {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        if self.stall.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.inner.record_durable(rec, timeout).await
    }

    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        self.inner.force_checkpoint(stream, timeout).await
    }
}

#[tokio::test]
async fn console_stop_never_waits_on_ledger() {
    let w = world(Opts::default()).await;
    let sink = Arc::new(Stalling {
        inner: w.ledger.clone(),
        stall: AtomicBool::new(false),
    });
    let mut svc = w.console.clone();
    svc.recorder.sink = sink.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = start(svc, listener, None, LIMITS).await.unwrap();
    sink.stall.store(true, Ordering::SeqCst);
    let stop = CancellationToken::new();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), running.run(stop))
        .await
        .expect("the listener stops without waiting for the ledger")
        .unwrap();
}
