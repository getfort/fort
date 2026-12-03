//! Admission: the in-flight caps and the summary of unrecorded refusals (design/02 §4.2 step 0,
//! §6.2; ENF-022, LED-005, LED-019, R35).
//!
//! A refusal at admission (overload, or a ledger that cannot take the record) is not recorded one
//! by one: it is counted per sandbox, and [`Gate::flush_overload`] writes one `gate_overload`
//! entry per affected agent stream. The locks guard plain counts, are never held across an
//! `.await`, and are recovered if poisoned: a count cut short by a panic can only be off by the
//! one call that panicked.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fort_core::ledger::{Actor, LedgerRecord, LedgerUnavailable, StreamRef};
use fort_core::ledger_payload::{EntryBody, GateOverload};
use fort_core::reason::{ReasonCode, codes};
use fort_core::{MonotonicInstant, SandboxId};

use crate::state::{Gate, GateConfig};

/// Counts per reason code.
type Counts = BTreeMap<ReasonCode, u32>;

/// The gate's admission state, shared by every evaluation of one gate.
#[derive(Default)]
pub(crate) struct Admission {
    /// In-flight evaluations per sandbox; an entry is removed when its count returns to 0.
    pub(super) inflight: Mutex<HashMap<SandboxId, u32>>,
    /// In-flight evaluations in total.
    pub(super) total: AtomicUsize,
    /// Unrecorded refusals since the last flush.
    pub(super) overload: Mutex<Overload>,
    /// Signal stops that `StopSwitch::stop` refused (the call was still denied).
    pub(super) signal_stop_failures: AtomicU64,
}

/// Unrecorded refusals per sandbox, at most [`Overload::MAX_SANDBOXES`]; past that they go to
/// one `system` bucket, so calls from sandbox ids the gate never learns cannot grow it.
#[derive(Default)]
pub(super) struct Overload {
    pub(super) counts: HashMap<SandboxId, Counts>,
    pub(super) system: Counts,
    /// When the first refusal of this window was counted.
    pub(super) since: Option<MonotonicInstant>,
}

impl Overload {
    /// How many sandboxes are counted one by one.
    pub(super) const MAX_SANDBOXES: usize = 4096;

    fn add(&mut self, sandbox: Option<&SandboxId>, counts: &Counts, at: MonotonicInstant) {
        let bucket = match sandbox {
            Some(s) if self.counts.contains_key(s) || self.counts.len() < Self::MAX_SANDBOXES => {
                self.counts.entry(s.clone()).or_default()
            }
            _ => &mut self.system,
        };
        for (code, n) in counts {
            let c = bucket.entry(code.clone()).or_default();
            *c = c.saturating_add(*n);
        }
        self.since = Some(self.since.map_or(at, |s| s.min(at)));
    }
}

/// One admitted evaluation. Dropping it, on any exit (including the deadline), gives back both
/// the sandbox's slot and the total slot.
pub(crate) struct Permit<'a> {
    admission: &'a Admission,
    sandbox: SandboxId,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut map = self.admission.inflight();
        if let Some(n) = map.get_mut(&self.sandbox) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.sandbox);
            }
        }
        drop(map);
        self.admission.release_total();
    }
}

impl Admission {
    fn inflight(&self) -> MutexGuard<'_, HashMap<SandboxId, u32>> {
        self.inflight.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn overload(&self) -> MutexGuard<'_, Overload> {
        self.overload.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn release_total(&self) {
        // The closure always returns `Some`, so this cannot fail.
        let _ = self
            .total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }

    /// Takes a total slot and a slot of `sandbox`, or neither: `arc_fail_overloaded` when either
    /// cap is reached (design/02 §6.2).
    pub(crate) fn admit(
        &self,
        sandbox: &SandboxId,
        cfg: &GateConfig,
    ) -> Result<Permit<'_>, ReasonCode> {
        let max_total = usize::try_from(cfg.max_inflight_total).unwrap_or(usize::MAX);
        self.total
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max_total).then_some(n + 1)
            })
            .map_err(|_| codes::FAIL_OVERLOADED)?;
        let mut map = self.inflight();
        let n = map.get(sandbox).copied().unwrap_or(0);
        if n >= cfg.max_inflight_per_sandbox {
            drop(map);
            self.release_total();
            return Err(codes::FAIL_OVERLOADED);
        }
        map.insert(sandbox.clone(), n + 1);
        Ok(Permit {
            admission: self,
            sandbox: sandbox.clone(),
        })
    }

    /// Counts one unrecorded refusal of `sandbox` with `code`.
    pub(crate) fn count(&self, sandbox: &SandboxId, code: &ReasonCode, at: MonotonicInstant) {
        let one = Counts::from([(code.clone(), 1)]);
        self.overload().add(Some(sandbox), &one, at);
    }

    /// Counts a signal stop that the stop switch refused.
    pub(crate) fn count_stop_failure(&self) {
        self.signal_stop_failures.fetch_add(1, Ordering::Relaxed);
    }

    fn take(&self) -> Overload {
        std::mem::take(&mut *self.overload())
    }
}

/// One stream's part of a flush: its sandboxes (`None` for the system bucket) and their counts.
type Parts = Vec<(Option<SandboxId>, Counts)>;

impl Gate {
    /// Writes one `gate_overload` entry per agent stream with refusals counted since the last
    /// flush (the sandbox's bound agent; `system` for a sandbox the gate does not know). Counts
    /// the ledger refuses are kept for the next flush. The gate starts no task: fortd calls this
    /// every 10 s (design/02 §6.2).
    pub fn flush_overload(&self) {
        let taken = self.admission.take();
        let Some(since) = taken.since else {
            return;
        };
        let deps = self.deps();
        let now = deps.clock.monotonic();
        let window = now.saturating_duration_since(since).as_millis();
        let window_ms = u32::try_from(window).unwrap_or(u32::MAX);
        let bindings = self.state.sandboxes.load();
        let mut streams: BTreeMap<StreamRef, Parts> = BTreeMap::new();
        for (sandbox, counts) in taken.counts {
            let stream = bindings
                .get(&sandbox)
                .map_or(StreamRef::System, |b| StreamRef::Agent(b.agent_id));
            streams
                .entry(stream)
                .or_default()
                .push((Some(sandbox), counts));
        }
        if !taken.system.is_empty() {
            let system = streams.entry(StreamRef::System).or_default();
            system.push((None, taken.system));
        }
        let ts = deps.clock.now();
        for (stream, parts) in streams {
            let mut counts_by_code = Counts::new();
            for (code, n) in parts.iter().flat_map(|(_, c)| c) {
                let c = counts_by_code.entry(code.clone()).or_default();
                *c = c.saturating_add(*n);
            }
            let body = EntryBody::GateOverload(GateOverload {
                window_ms,
                counts_by_code,
            });
            let written = LedgerRecord::new(stream, ts, Actor::System {}, None, body, None)
                .map_err(|e| e.reason_code())
                .and_then(|rec| {
                    let ticket = deps.ledger.try_record(rec);
                    ticket.map_err(LedgerUnavailable::reason_code)
                });
            if let Err(code) = written {
                tracing::warn!(%stream, code = code.as_str(), "gate_overload kept for the next flush");
                let mut overload = self.admission.overload();
                for (sandbox, counts) in &parts {
                    overload.add(sandbox.as_ref(), counts, since);
                }
            }
        }
    }
}
