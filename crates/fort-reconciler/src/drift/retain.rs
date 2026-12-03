//! Drift detections retained until durable (RTM-010, design/06 §3.9.1), with one delivery path
//! (the coordinator's decision on #191): each exact record is kept in the `state.db` outbox, in
//! one transaction, before anything that can be cancelled, and the LED-017 drainer alone appends
//! it, exactly once by its outbox id, after a restart too. A refused enqueue fails the pass and
//! the record stays owed here, verbatim. No remediation of the agent runs until none of its
//! detections waits in the outbox, and an episode is never written twice.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

use fort_core::ledger::payload::{DriftDetected, DriftKind, EntryBody};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::{AgentId, Generation, SandboxId};

use super::Detection;
use crate::exec::ledger_events::Common;
use crate::model::DesiredAgent;
use crate::{ReconcileError, ReconcilerDeps};

/// One episode: the sandbox and generation it was seen on, a kind and the observed value that
/// opened it. A replacement sandbox with the same drift is a new episode with its own record.
type Key = (SandboxId, Generation, DriftKind, String);

/// `Some(body)`: the record is still owed. `None`: it is durable.
type Episodes = HashMap<Key, Option<EntryBody>>;

/// Outbox rows read per check; a full page may hide one, so it holds (fail closed).
const OUTBOX_SCAN: u32 = 256;

/// Open drift episodes by agent, in memory.
#[derive(Default)]
pub(crate) struct Drifts {
    open: Mutex<HashMap<AgentId, Episodes>>,
    /// Agents seen with no detection waiting in the outbox since this process started, or since
    /// one of theirs was last kept there.
    clear: Mutex<HashSet<AgentId>>,
}

impl Drifts {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<AgentId, Episodes>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes in this pass's detections: episodes of kinds no longer detected end (once durable),
    /// each new one is kept as its exact record, and every record still owed is returned. Only a
    /// `complete` pass (the runtime and the policy both read) can say a kind is no longer
    /// detected: after an unread one every episode stays, so an unchanged drift is not
    /// recorded again on the next good read.
    fn owed(
        &self,
        (agent, sandbox, generation): (AgentId, &SandboxId, Generation),
        (found, complete): (&[Detection], bool),
        body: impl Fn(&Detection) -> EntryBody,
    ) -> Vec<(Key, EntryBody)> {
        let mut open = self.lock();
        let seen = open.entry(agent).or_default();
        // An episode of another sandbox or generation ends here too, once its record is durable.
        if complete {
            seen.retain(|(s, g, k, _), owed| {
                owed.is_some()
                    || (s == sandbox && *g == generation && found.iter().any(|f| f.kind == *k))
            });
        }
        for f in found {
            seen.entry((sandbox.clone(), generation, f.kind, f.observed.clone()))
                .or_insert_with(|| Some(body(f)));
        }
        seen.iter()
            .filter_map(|(k, b)| b.clone().map(|b| (k.clone(), b)))
            .collect()
    }

    fn durable(&self, agent: AgentId, key: &Key) {
        if let Some(seen) = self.lock().get_mut(&agent)
            && let Some(slot) = seen.get_mut(key)
        {
            *slot = None;
        }
    }

    /// Whether a record is still owed for `agent` (a failed append left it).
    #[cfg(test)]
    pub(crate) fn owes(&self, agent: AgentId) -> bool {
        self.lock()
            .get(&agent)
            .is_some_and(|s| s.values().any(Option::is_some))
    }

    /// Keeps every detection of the pass, and any earlier one still owed, in the outbox before
    /// the pass does anything else, and holds the pass until the drainer has landed them all.
    pub(crate) async fn record(
        &self,
        deps: &ReconcilerDeps,
        d_: &DesiredAgent,
        sandbox: &fort_core::SandboxId,
        (found, complete): (&[Detection], bool),
    ) -> Result<(), ReconcileError> {
        let agent = d_.record.agent.id;
        let common = Common::of(&d_.record);
        let body = |f: &Detection| {
            EntryBody::DriftDetected(DriftDetected {
                generation: common.generation,
                bundle_hash: common.bundle_hash,
                intent_hash: common.intent_hash,
                sandbox_id: sandbox.clone(),
                drift: f.kind,
                expected: f.expected.clone(),
                observed: f.observed.clone(),
            })
        };
        let stream = StreamRef::Agent(agent);
        // Rule (c): until this agent is seen clear, every episode not to be recorded again is
        // restored first: those waiting in the outbox (an earlier lifetime's, or this one's) and
        // those already on the ledger for this sandbox since its newest correction, wherever the
        // drainer has got to. So an unchanged drift is never recorded a second time. Unreadable
        // or undecidable: the pass waits (fail closed).
        let restored = if self.clear_lock().contains(&agent) {
            None
        } else {
            let rows = waiting(deps, stream).await?;
            let landed = super::lookup::window(deps, agent, sandbox, None)
                .await
                .map_err(|_| super::correct::unrecorded())?;
            self.restore(agent, &rows);
            self.restore(agent, &landed);
            Some(rows)
        };
        let mut kept = false;
        let at = (agent, sandbox, common.generation);
        for (key, body) in self.owed(at, (found, complete), body) {
            // No longer clear from here on, whatever happens below (a failed or cancelled check
            // included): only a later successful empty-outbox check clears it again.
            self.clear_lock().remove(&agent);
            let draft =
                LedgerDraft::new(stream.id(), deps.clock.now(), Actor::System {}, None, body)?;
            deps.outbox.enqueue(draft).await?;
            self.durable(agent, &key);
            kept = true;
            // Once per episode, after its record is durable.
            deps.status.count_drift(key.2.as_str());
        }
        // Nothing remediates until none of this agent's detections waits in the outbox.
        // Kept but not yet landed is the normal case (the drainer polls): a short wait, not an
        // error.
        if kept || restored.is_some() {
            let deadline = tokio::time::Instant::now() + super::correct::LANDING;
            while !waiting(deps, stream).await?.is_empty() {
                if tokio::time::Instant::now() >= deadline {
                    return Err(super::correct::unrecorded());
                }
                tokio::time::sleep(super::correct::LANDING_POLL).await;
            }
            self.clear_lock().insert(agent);
        }
        Ok(())
    }

    /// The episodes of `rows` as durable ones: in the outbox, which lands them, or landed.
    fn restore(&self, agent: AgentId, rows: &[DriftDetected]) {
        let mut open = self.lock();
        let seen = open.entry(agent).or_default();
        for d in rows {
            let key = (
                d.sandbox_id.clone(),
                d.generation,
                d.drift,
                d.observed.clone(),
            );
            // Durable already: a body still pending here (an enqueue that committed but was cut
            // off before it answered) is owed no more, so it is never kept twice.
            seen.insert(key, None);
        }
    }

    fn clear_lock(&self) -> std::sync::MutexGuard<'_, HashSet<AgentId>> {
        self.clear.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The detections of `stream` still waiting in the outbox. A full page may hide one, so it is an
/// error: the pass waits (fail closed).
async fn waiting(
    deps: &ReconcilerDeps,
    stream: StreamRef,
) -> Result<Vec<DriftDetected>, ReconcileError> {
    let rows = deps.outbox.pending(OUTBOX_SCAN).await?;
    if rows.len() >= usize::try_from(OUTBOX_SCAN).unwrap_or(usize::MAX) {
        return Err(super::correct::unrecorded());
    }
    let id = stream.id();
    Ok(rows
        .iter()
        .filter(|r| r.draft.stream_id() == &id)
        .filter_map(|r| match r.draft.body() {
            EntryBody::DriftDetected(d) => Some(d.clone()),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
#[path = "retain_tests.rs"]
mod tests;
