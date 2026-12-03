//! Required evidence is owned independently of worker passes and retries the exact
//! record. Invalid evidence refuses the write; no payload is silently replaced.
use super::LEDGER_TIMEOUT;
use crate::{ReconcileError, ReconcilerDeps};
use fort_core::TimestampMs;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, LedgerError, LedgerRecord, StreamRef};
use fort_core::runtime::RuntimeError;
use std::time::Duration;

pub(crate) async fn durable(
    deps: &ReconcilerDeps,
    stream: StreamRef,
    body: EntryBody,
) -> Result<(), ReconcileError> {
    durable_record(deps, &record(stream, deps.clock.now(), body)?).await
}

/// One exact system record, which a caller may freeze before its first append.
pub(crate) fn record(
    stream: StreamRef,
    ts: TimestampMs,
    body: EntryBody,
) -> Result<LedgerRecord, ReconcileError> {
    Ok(LedgerRecord::new(
        stream,
        ts,
        Actor::System {},
        None,
        body,
        None,
    )?)
}

/// Appends exactly `record` (never a rebuilt one) until it is durable or refused.
pub(crate) async fn durable_record(
    deps: &ReconcilerDeps,
    record: &LedgerRecord,
) -> Result<(), ReconcileError> {
    loop {
        let result = tokio::select! {
            () = deps.cancel.cancelled() => return Err(RuntimeError::Unavailable { retry_after: Duration::ZERO }.into()),
            result = deps.ledger.record_durable(record.clone(), LEDGER_TIMEOUT) => result,
        };
        match result {
            Ok(_) => return Ok(()),
            Err(e @ LedgerError::Invalid(_)) => return Err(e.into()),
            Err(_) => tokio::select! {
                () = deps.cancel.cancelled() => return Err(RuntimeError::Unavailable { retry_after: Duration::ZERO }.into()),
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
            },
        }
    }
}
