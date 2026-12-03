//! Selective durable-evidence faults. Other targets/kinds remain healthy.
use async_trait::async_trait;
use fort_core::ledger::{
    CheckpointRef, DecisionSink, DurableSink, EntryRef, LedgerError, LedgerRecord,
    LedgerUnavailable, RecordSlot, RecordTicket, StreamId,
};
use fort_testkit::FakeLedger;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use tokio::sync::watch;

pub struct LedgerFault {
    pub inner: FakeLedger,
    kind: &'static str,
    failed: AtomicBool,
    held: watch::Sender<bool>,
    attempts: Mutex<Vec<LedgerRecord>>,
}
impl LedgerFault {
    pub fn new(inner: FakeLedger, kind: &'static str) -> Self {
        Self {
            inner,
            kind,
            failed: AtomicBool::new(false),
            held: watch::channel(false).0,
            attempts: Mutex::default(),
        }
    }
    pub fn fail(&self, failed: bool) {
        self.failed.store(failed, Ordering::SeqCst);
    }
    pub fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }
    pub fn attempts(&self) -> Vec<LedgerRecord> {
        self.attempts.lock().unwrap().clone()
    }
}
impl DecisionSink for LedgerFault {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        self.inner.try_reserve()
    }
    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        self.inner.try_record(rec)
    }
}
#[async_trait]
impl DurableSink for LedgerFault {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        if rec.body().kind().as_str() == self.kind {
            self.attempts.lock().unwrap().push(rec.clone());
            if self.failed.load(Ordering::SeqCst) {
                return Err(LedgerError::Timeout);
            }
            let mut held = self.held.subscribe();
            held.wait_for(|held| !held).await.unwrap();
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
