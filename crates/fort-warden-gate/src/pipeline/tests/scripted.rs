//! A decision sink whose durability waits are scripted: each accepted record keeps its place in
//! the ledger (a `FakeLedger` underneath), and its ticket answers as a test says, after the time
//! it says, on the test clock and tokio's both.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::ledger::{
    DecisionSink, LedgerError, LedgerRecord, LedgerUnavailable, RecordSlot, RecordTicket,
};
use fort_testkit::TestClock;
use fort_testkit::ledger::FakeLedger;
use tokio::sync::Notify;

use super::support::World;
use crate::state::GateConfig;

/// What one record's durability wait does.
#[derive(Clone)]
pub(super) struct Script {
    /// How long the commit takes.
    pub(super) delay: Duration,
    /// What it answers once that time has passed (`Ok` once the wait is within its timeout).
    pub(super) result: Result<(), LedgerError>,
    /// A ticket that answers `Ok` after `delay` whatever timeout it was given.
    pub(super) overrun: bool,
    /// The commit also waits for this notify (within its timeout).
    pub(super) hold: Option<Arc<Notify>>,
}

impl Script {
    /// Commits at once.
    pub(super) fn ok() -> Self {
        Self::after(Duration::ZERO)
    }

    /// Commits after `delay`; a wait with a shorter timeout times out.
    pub(super) fn after(delay: Duration) -> Self {
        Self {
            delay,
            result: Ok(()),
            overrun: false,
            hold: None,
        }
    }

    /// Does not commit within any timeout a test will give it.
    pub(super) fn never() -> Self {
        Self::after(Duration::from_hours(1))
    }

    /// The commit fails with `e` at once.
    pub(super) fn fail(e: LedgerError) -> Self {
        Self {
            result: Err(e),
            ..Self::ok()
        }
    }

    /// Commits after `delay` even when the wait's timeout is shorter (a ledger that ignores it).
    pub(super) fn overrunning(delay: Duration) -> Self {
        Self {
            overrun: true,
            ..Self::after(delay)
        }
    }

    /// Commits once `release` is told.
    pub(super) fn held(release: &Arc<Notify>) -> Self {
        Self {
            hold: Some(Arc::clone(release)),
            ..Self::ok()
        }
    }
}

/// What a ticket's wait needs, shared with the slots and tickets the sink hands out.
#[derive(Clone)]
struct Parts {
    clock: TestClock,
    scripts: Arc<Mutex<VecDeque<Script>>>,
    waits: Arc<Mutex<Vec<Duration>>>,
    started: Arc<Notify>,
}

impl Parts {
    /// `ticket`, answering as the next script says.
    fn wrap(&self, ticket: RecordTicket) -> RecordTicket {
        let script = self.scripts.lock().unwrap().pop_front();
        let script = script.unwrap_or_else(Script::ok);
        let me = self.clone();
        RecordTicket::new(move |timeout| {
            Box::pin(async move {
                me.waits.lock().unwrap().push(timeout);
                me.started.notify_one();
                let spent = if script.overrun {
                    script.delay
                } else {
                    script.delay.min(timeout)
                };
                if !spent.is_zero() {
                    me.clock.advance(spent);
                    tokio::time::sleep(spent).await;
                }
                if !script.overrun && script.delay > timeout {
                    return Err(LedgerError::Timeout);
                }
                if let Some(release) = &script.hold {
                    let released = tokio::time::timeout(timeout, release.notified()).await;
                    if released.is_err() {
                        return Err(LedgerError::Timeout);
                    }
                }
                script.result?;
                ticket.durable(timeout).await
            })
        })
    }
}

/// The scripted sink. Every record (reserved or queued) takes the next script, `Script::ok()`
/// when none is left.
pub(super) struct ScriptedLedger {
    inner: FakeLedger,
    parts: Parts,
    refuse_queued: AtomicBool,
    /// Told when a `durable` wait begins.
    pub(super) started: Arc<Notify>,
}

impl ScriptedLedger {
    fn new(inner: FakeLedger, clock: TestClock) -> Self {
        let started = Arc::new(Notify::new());
        let parts = Parts {
            clock,
            scripts: Arc::new(Mutex::new(VecDeque::new())),
            waits: Arc::new(Mutex::new(Vec::new())),
            started: Arc::clone(&started),
        };
        Self {
            inner,
            parts,
            refuse_queued: AtomicBool::new(false),
            started,
        }
    }

    /// The scripts of the next records, in order.
    pub(super) fn script(&self, scripts: impl IntoIterator<Item = Script>) {
        self.parts.scripts.lock().unwrap().extend(scripts);
    }

    /// From now on `try_record` (what the linked denial uses) refuses, as a stopped writer would.
    pub(super) fn refuse_queued(&self) {
        self.refuse_queued.store(true, Ordering::SeqCst);
    }

    /// The timeouts of the `durable` waits made so far.
    pub(super) fn waits(&self) -> Vec<Duration> {
        self.parts.waits.lock().unwrap().clone()
    }
}

impl DecisionSink for ScriptedLedger {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        let slot = self.inner.try_reserve()?;
        let parts = self.parts.clone();
        // The script is taken when the record is committed, so records keep their order.
        Ok(RecordSlot::new(move |rec: LedgerRecord| {
            parts.wrap(slot.record(rec))
        }))
    }

    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        if self.refuse_queued.load(Ordering::SeqCst) {
            return Err(LedgerUnavailable::Stopped);
        }
        Ok(self.parts.wrap(self.inner.try_record(rec)?))
    }
}

/// The gate's wait, as `gate_durable_timeout_ms` defaults.
pub(super) const WAIT: Duration = Duration::from_millis(15);

/// A world whose gate waits `WAIT` for its decision to be durable, over a scripted ledger.
pub(super) async fn world(config: impl FnOnce(&mut GateConfig)) -> (World, Arc<ScriptedLedger>) {
    let made = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&made);
    let w = World::build_with_ledger(
        Vec::new(),
        |c| {
            c.durable_wait = Some(WAIT);
            config(c);
        },
        move |ledger, clock| {
            let sink = Arc::new(ScriptedLedger::new(ledger.clone(), clock.clone()));
            *slot.lock().unwrap() = Some(Arc::clone(&sink));
            sink
        },
    )
    .await;
    let sink = made
        .lock()
        .unwrap()
        .take()
        .expect("the world built its sink");
    (w, sink)
}
