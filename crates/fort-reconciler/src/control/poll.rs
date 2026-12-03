//! Restriction polling and reporting are separate tasks. A blocked append/global
//! read cannot hold the stop subscription or a known target's dispatch.
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::{Actor, LedgerRecord, StreamRef};
use fort_core::runtime::RuntimeError;

use super::RestrictionControl;
use crate::ReconcilerDeps;
use crate::exec::LEDGER_TIMEOUT;

const POLL: Duration = Duration::from_secs(1);
const READ: Duration = Duration::from_secs(2);

pub(super) fn start(control: &Arc<RestrictionControl>, deps: ReconcilerDeps) {
    let c = control.clone();
    let d = deps.clone();
    deps.tasks.spawn(async move {
        loop {
            let epoch = c.begin_poll();
            let info = tokio::select! {
                () = c.cancel.cancelled() => return,
                result = tokio::time::timeout(READ, d.runtime.info()) => result.unwrap_or(Err(RuntimeError::Timeout)),
            };
            c.observe_info(&info);
            // Publish missing governance before the possibly held global read.
            let global = tokio::select! {
                () = c.cancel.cancelled() => return,
                result = tokio::time::timeout(READ, d.runtime.global_policy_active()) => result.unwrap_or(Err(RuntimeError::Timeout)),
            };
            c.finish_poll(epoch, &info, &global);
            tokio::select! {
                () = c.cancel.cancelled() => return,
                () = tokio::time::sleep(POLL) => {}
            }
        }
    });
    start_reporting(control.clone(), deps);
}

fn start_reporting(c: Arc<RestrictionControl>, deps: ReconcilerDeps) {
    deps.tasks.spawn(async move {
        let mut pending = None;
        loop {
            if c.cancel.is_cancelled() {
                return;
            }
            if pending.is_none()
                && let Some((sequence, body)) = c.pending_edge()
            {
                match LedgerRecord::new(
                    StreamRef::System,
                    deps.clock.now(),
                    Actor::System {},
                    None,
                    body,
                    None,
                ) {
                    Ok(record) => pending = Some((sequence, record)),
                    Err(_) => {
                        tracing::error!("restriction evidence is invalid; admission stays held");
                    }
                }
            }
            if let Some((sequence, record)) = pending.as_ref() {
                let result = tokio::select! {
                    () = c.cancel.cancelled() => return,
                    result = deps.ledger.record_durable(record.clone(), LEDGER_TIMEOUT) => result,
                };
                if result.is_ok() {
                    c.ack_edge(*sequence);
                    pending = None;
                    continue;
                }
            }
            tokio::select! {
                () = c.cancel.cancelled() => return,
                () = c.edge_wake.notified() => {}
                () = tokio::time::sleep(POLL) => {}
            }
        }
    });
}
