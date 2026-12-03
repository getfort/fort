//! Which drift an op corrects, found again from the ledger (decision 5).
//!
//! Nothing durable on an `UpdatePolicy` op or a drift-hold Stop says what it corrects, so after a
//! restart the answer is read back: the drift records of the agent's stream before the op was
//! issued, for this exact sandbox, back to the newest earlier `drift_corrected`. Detection is
//! always durable before any remediation, so a correction always has a candidate in that window.
//! No candidate therefore means the op was not a correction (it finishes normally); only an
//! unreadable, overflowing or ambiguous window keeps it open (fail safe).

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{DriftDetected, DriftKind, EntryBody, EntryKind};
use fort_core::{AgentId, SandboxId, TimestampMs};
use fort_store::types::{EntryQuery, MAX_ENTRY_PAGE};

use crate::ReconcilerDeps;

/// More pages than this is an overflow: the window is not read to its end, so nothing is decided.
const MAX_PAGES: usize = 20;

/// What a correction is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Correctable {
    /// An in-place policy update: only policy drift.
    Update,
    /// A drift-hold Stop: policy, provider or image drift.
    Hold,
}

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// The drift the op corrects.
    Kind(DriftKind),
    /// No candidate in the window: not a correction.
    NotACorrection,
    /// Overflowed or ambiguous: the op stays open, and this can never be decided.
    Unresolved,
    /// The window could not be read or bounded (a ledger outage): the op stays open, and a
    /// later read may decide it.
    Unreadable,
}

fn policy(k: DriftKind) -> bool {
    matches!(k, DriftKind::PolicyChanged | DriftKind::PolicyUnattributed)
}

fn spec(k: DriftKind) -> bool {
    matches!(k, DriftKind::ProvidersChanged | DriftKind::ImageChanged)
}

fn allowed(c: Correctable, k: DriftKind) -> bool {
    policy(k) || (c == Correctable::Hold && spec(k))
}

/// Pure choice among the detections of one window, newest first, none of them corrected: the
/// newest policy kind wins; else exactly one distinct spec kind; else unresolved. Nothing the
/// correction cannot be for is a candidate.
pub(crate) fn pick(window: &[DriftKind], c: Correctable) -> Resolved {
    let candidates: Vec<DriftKind> = window.iter().copied().filter(|k| allowed(c, *k)).collect();
    if let Some(k) = candidates.iter().copied().find(|k| policy(*k)) {
        return Resolved::Kind(k);
    }
    let mut distinct: Vec<DriftKind> = Vec::new();
    for k in candidates {
        if !distinct.contains(&k) {
            distinct.push(k);
        }
    }
    match distinct.as_slice() {
        [] => Resolved::NotACorrection,
        [one] => Resolved::Kind(*one),
        _ => Resolved::Unresolved,
    }
}

/// Reads the window and picks. `issued_at` is when the op was issued: only records strictly
/// before it count (its own detection is durable before it exists).
pub(crate) async fn resolve(
    deps: &ReconcilerDeps,
    agent: AgentId,
    sandbox: &SandboxId,
    issued_at: TimestampMs,
    c: Correctable,
) -> Resolved {
    let Some(to) = issued_at
        .as_millis()
        .checked_add(1)
        .map(TimestampMs::from_millis)
    else {
        return Resolved::Unreadable;
    };
    match window(deps, agent, sandbox, Some(to)).await {
        Ok(seen) => pick(&seen.iter().map(|d| d.drift).collect::<Vec<_>>(), c),
        Err(r) => r,
    }
}

/// The detections of `sandbox` on the agent's stream after its newest correction, newest first,
/// before `to` if given. `Unreadable` for a failed read, `Unresolved` when the pages run out
/// before the window's end.
pub(crate) async fn window(
    deps: &ReconcilerDeps,
    agent: AgentId,
    sandbox: &SandboxId,
    to: Option<TimestampMs>,
) -> Result<Vec<DriftDetected>, Resolved> {
    let mut query = EntryQuery {
        streams: Some(vec![StreamRef::Agent(agent).id()]),
        kinds: vec![EntryKind::DriftDetected, EntryKind::DriftCorrected],
        to,
        descending: true,
        limit: MAX_ENTRY_PAGE,
        ..EntryQuery::default()
    };
    let mut window = Vec::new();
    for _ in 0..MAX_PAGES {
        let Ok(page) = deps.ledger_read.query(&query).await else {
            return Err(Resolved::Unreadable);
        };
        for entry in &page.entries {
            match &entry.core.body {
                // The newest earlier correction of this sandbox ends the window.
                EntryBody::DriftCorrected(done) if &done.sandbox_id == sandbox => {
                    return Ok(window);
                }
                EntryBody::DriftDetected(seen) if &seen.sandbox_id == sandbox => {
                    window.push(seen.clone());
                }
                _ => {}
            }
        }
        match page.next {
            Some(next) => query.after = Some(next),
            None => return Ok(window),
        }
    }
    // Out of pages before the window's end: nothing is decided.
    Err(Resolved::Unresolved)
}

#[cfg(test)]
#[path = "lookup_tests.rs"]
mod tests;
