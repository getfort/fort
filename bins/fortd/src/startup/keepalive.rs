//! Step 15 (design/06 §3.2): the watchdog task, started once `READY=1` is sent. It sends
//! `WATCHDOG=1` every `WatchdogSec/2` only while every watched part is making progress
//! (OPS-012); not under systemd (no `WATCHDOG_USEC`, or another `WATCHDOG_PID`) it does not run.

use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_core::Heartbeat;
use fort_ledger::writer::LedgerWriter;
use fort_openshell::ServerBeats;
use fort_openshell::interceptor::InterceptorHandles;
use fort_store::repos::MetaRepo;
use fort_warden_gate::Gate;

use super::build::Built;
use crate::notify::Notifier;
use crate::watchdog::{Limits, Part, Watchdog};

/// The beats of the parts bound at step 11 and the timers of step 13.
pub(super) struct Beats {
    pub(super) gate_accept: Heartbeat,
    pub(super) otlp: ServerBeats,
    pub(super) approvals: Heartbeat,
}

/// The parts the watchdog watches, each with every beat that must stay fresh.
fn parts(
    gate: &Gate,
    writer: &LedgerWriter,
    interceptor: &InterceptorHandles,
    b: Beats,
) -> Vec<Part> {
    let both = |s: ServerBeats| [s.accept, s.requests];
    Part::list([
        ("gate", vec![b.gate_accept, gate.heartbeat()]),
        ("ledger", vec![writer.heartbeat()]),
        ("otlp", both(b.otlp).to_vec()),
        (
            "interceptor",
            interceptor
                .beats()
                .into_iter()
                .flat_map(both)
                .chain([interceptor.audit_beat()])
                .collect(),
        ),
        ("approvals", vec![b.approvals]),
    ])
}

/// What the watchdog task is made from.
pub(super) struct Inputs<'a> {
    pub(super) cfg: &'a DaemonConfig,
    pub(super) built: &'a Built,
    pub(super) writer: &'a LedgerWriter,
    pub(super) interceptor: &'a InterceptorHandles,
    pub(super) beats: Beats,
    pub(super) notify: &'a Notifier,
    /// `WatchdogSec/2`; `None` when systemd set no watchdog for this process.
    pub(super) every: Option<std::time::Duration>,
}

/// Starts the watchdog on the background group, unless systemd set no watchdog for this process.
pub(super) fn start(i: Inputs<'_>) {
    let Inputs {
        cfg,
        built,
        writer,
        interceptor,
        beats,
        notify,
        every,
    } = i;
    let Some(every) = every else {
        tracing::info!("no systemd watchdog for this process; the watchdog task is off");
        return;
    };
    let meta: Arc<dyn MetaRepo> = built.store.clone();
    let dog = Watchdog {
        parts: parts(&built.gate, writer, interceptor, beats),
        meta,
        reconciler: built.reconciler_beat.clone(),
        notifier: notify.clone(),
        limits: Limits::production(cfg),
    };
    let bg = &built.groups.background;
    bg.tracker.spawn(dog.run(every, bg.token.clone()));
    tracing::info!(every_secs = every.as_secs(), "watchdog started");
}
