//! Adoption after state loss (RTM-003) and orphans (RTM-014), design/06 §3.10.
//!
//! The enforcer lists every Fort-labelled sandbox once a second and keeps each *new or changed*
//! listing in a retained inbox. One task per item sorts the sandbox (`classify`): a live probe
//! run's is skipped; one already in the map is linked; one whose agent is present at its
//! generation with no live row is adopted through its own create op; one an open create op
//! names is left to that op's settlement; anything else is an orphan, quarantined and, with an
//! active bundle, deleted. An item is acknowledged (which also ends the hold it put on the
//! agent's creates) only when nothing is left to do for it; until then the next pass retries it
//! with a backoff. A held Stop, Delete or classification for one sandbox never holds another's.
//! Unlabelled sandboxes are never listed, so they are never touched.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::SandboxId;
use fort_core::runtime::{AdoptedSandbox, OpId};
use tokio::time::Instant;

use crate::exec::enforcer::Enforcer;
use crate::exec::enforcer::discovery::DiscoveryId;
use crate::queue::KeyedQueue;
use crate::{QueueKey, ReconcileError, ReconcilerDeps};

mod classify;
mod link;
mod orphan;

pub(crate) use classify::Found;
pub(crate) use link::{digest, hashes_for};

/// How often the inbox is read.
const POLL: Duration = Duration::from_millis(200);
/// How long an item that could not be finished waits before its next task.
const RETRY: Duration = Duration::from_secs(1);
/// The longest wait after repeated failures.
const MAX_BACKOFF: Duration = Duration::from_mins(5);
/// How often a live probe run's sandbox is looked at again, to see its run end.
const LIVE_PROBE: Duration = Duration::from_secs(5);

/// What a task decided for its item.
#[derive(Clone, Copy)]
pub(super) enum Done {
    /// Nothing is left: acknowledge, which releases the agent's hold.
    Ack,
    /// A live probe run's sandbox: acknowledged without classifying it and its listing
    /// forgotten, so the next listing republishes it and it is looked at again (at most every
    /// [`LIVE_PROBE`]): a run that ends is seen without waiting for a relist.
    Live,
    /// Fresh reads found the discovery obsolete (relabelled or replaced) and published what is
    /// there now: acknowledged as for `Ack`, but its identity is not classified.
    Obsolete,
    /// Something is left and nothing was achieved: the item stays, tried again after a second,
    /// and its failure count stays as it is.
    Retry,
    /// A Stop was answered: the item stays, tried again after a second, and the failure count
    /// starts over.
    Progress,
    /// An error, a refusal or a failed call: the item stays, tried again after a growing wait
    /// (1 s, doubling, at most five minutes), so a persistent failure writes a bounded number of
    /// journal rows.
    Backoff,
}

/// The wait after the `n`-th failure in a row.
pub(crate) fn backoff(n: u32) -> Duration {
    RETRY
        .saturating_mul(1_u32 << n.saturating_sub(1).min(16))
        .min(MAX_BACKOFF)
}

/// The adoption driver's process state.
#[derive(Default)]
pub(crate) struct Adoption {
    /// Sandboxes with a task running: never two for one.
    in_flight: Mutex<HashSet<SandboxId>>,
    /// When a sandbox that was not finished may be tried again, and the identity it was for: a
    /// changed identity is a fresh cause and is not held back, a relist of the same is not.
    retry: Mutex<HashMap<SandboxId, (DiscoveryId, Instant)>>,
    /// Failures in a row of each item, for its backoff.
    fails: Mutex<HashMap<SandboxId, u32>>,
    /// Sandboxes linked by an adoption whose bookkeeping has not completed.
    unfinished: link::Unfinished,
    /// Orphans already recorded by this process: one `sandbox_orphaned` per sandbox and action.
    reported: Mutex<HashSet<(SandboxId, bool)>>,
    /// The last quarantine Stop of each orphan and the running reads seen after its answer.
    /// Bound to the identity and registry incarnation it was taken for: a relabelled or
    /// re-inserted target's counter starts over, and so does its baseline.
    stops: Mutex<HashMap<SandboxId, StopBaseline>>,
}

/// A quarantine Stop's op and the running reads its target had when it was answered.
#[derive(Clone)]
pub(crate) struct StopBaseline {
    pub found: DiscoveryId,
    pub incarnation: Option<u64>,
    pub op: OpId,
    pub reads: u64,
}

impl StopBaseline {
    /// The op and the baseline for the target as it is now: another identity or incarnation
    /// counts from zero, since its counter started over.
    pub(crate) fn counted(
        &self,
        found: Option<&DiscoveryId>,
        incarnation: Option<u64>,
    ) -> (OpId, u64) {
        let same = Some(&self.found) == found && self.incarnation == incarnation;
        (self.op, if same { self.reads } else { 0 })
    }
}

/// Starts the driver beside the workers; it ends with the daemon's lifetime.
pub(crate) fn start(deps: &ReconcilerDeps, queue: &Arc<KeyedQueue>) {
    let (deps, queue) = (deps.clone(), Arc::clone(queue));
    let adoption = Arc::new(Adoption::default());
    let mut snapshot_taken = leftovers(&deps);
    deps.tasks.clone().spawn(async move {
        tokio::select! {
            () = deps.cancel.cancelled() => return,
            taken = snapshot_taken.wait_for(|taken| *taken) => if taken.is_err() { return },
        }
        loop {
            tokio::select! {
                () = deps.cancel.cancelled() => return,
                () = tokio::time::sleep(POLL) => {}
            }
            let Some(e) = deps.control.enforcer() else {
                continue;
            };
            for (id, (item, s)) in newest(e.peek_discoveries()) {
                let Some(found) = DiscoveryId::of(&s.observation) else {
                    continue;
                };
                if !adoption.claim(&id, &found) {
                    continue;
                }
                let (a, d, q, e) = (adoption.clone(), deps.clone(), queue.clone(), e.clone());
                deps.tasks.spawn(async move {
                    // A step that hangs (a stuck store) never holds up the daemon's shutdown: the
                    // item stays unacknowledged and the next lifetime handles it again.
                    let done = tokio::select! {
                        () = d.cancel.cancelled() => return,
                        done = a.handle(&d, &e, &q, &s) => match done {
                            Ok(done) => done,
                            Err(error) => {
                                tracing::warn!(sandbox = %id, %error, "adoption: not finished, retried");
                                Done::Backoff
                            }
                        },
                    };
                    a.finish(&id, (item, found), done, &e);
                });
            }
        }
    });
}

/// The orphan Deletes an earlier lifetime left are read once, before the driver issues any
/// Delete of its own (the receiver turns true then), and only those are ended. They are ended
/// beside the discoveries, never ahead of them: one that will not end holds no other orphan's
/// quarantine.
fn leftovers(deps: &ReconcilerDeps) -> tokio::sync::watch::Receiver<bool> {
    let (snapshot, snapshot_taken) = tokio::sync::watch::channel(false);
    let leftovers = deps.clone();
    deps.tasks.spawn(async move {
        let ids = loop {
            match orphan::leftovers(&leftovers).await {
                Ok(ids) => break ids,
                Err(error) => tracing::warn!(%error, "adoption: leftover orphan deletes unread"),
            }
            tokio::select! {
                () = leftovers.cancel.cancelled() => return,
                () = tokio::time::sleep(POLL) => {}
            }
        };
        let _ = snapshot.send(true);
        while let Err(error) = orphan::end_leftovers(&leftovers, &ids).await {
            tracing::warn!(%error, "adoption: leftover orphan deletes not ended, retried");
            tokio::select! {
                () = leftovers.cancel.cancelled() => return,
                () = tokio::time::sleep(POLL) => {}
            }
        }
    });
    snapshot_taken
}

/// The newest retained item of each sandbox: an older one is settled by the newer one's
/// acknowledgement, and never handled in its place.
fn newest(items: Vec<(u64, AdoptedSandbox)>) -> HashMap<SandboxId, (u64, AdoptedSandbox)> {
    let mut by_sandbox = HashMap::new();
    for (item, s) in items {
        if let Some(id) = s.observation.sandbox.id.clone() {
            // The inbox is ordered by item, so a later entry is newer.
            by_sandbox.insert(id, (item, s));
        }
    }
    by_sandbox
}

impl Adoption {
    /// Takes the sandbox for a task unless one runs or its wait has not passed. Only a changed
    /// identity is a fresh cause (no wait, and the count starts over), and only once the sandbox
    /// is actually taken; a relist or a renumbered copy of the same listing is not.
    fn claim(&self, id: &SandboxId, found: &DiscoveryId) -> bool {
        let mut in_flight = link::lock(&self.in_flight);
        if in_flight.contains(id) {
            return false;
        }
        let mut retry = link::lock(&self.retry);
        match retry.get(id) {
            Some((same, at)) if same == found && *at > Instant::now() => return false,
            Some((same, _)) if same != found => {
                retry.remove(id);
                link::lock(&self.fails).remove(id);
            }
            _ => {}
        }
        in_flight.insert(id.clone())
    }

    fn finish(&self, id: &SandboxId, (item, found): (u64, DiscoveryId), done: Done, e: &Enforcer) {
        if self.record(id, found, done) {
            match done {
                Done::Obsolete => e.ack_obsolete(item),
                Done::Live => e.ack_live(item),
                _ => e.ack_discovery(item),
            }
        }
        link::lock(&self.in_flight).remove(id);
    }

    /// The wait and failure count after `done`; `true` for an acknowledgement.
    fn record(&self, id: &SandboxId, found: DiscoveryId, done: Done) -> bool {
        let wait = match done {
            Done::Ack | Done::Obsolete => {
                link::lock(&self.retry).remove(id);
                link::lock(&self.fails).remove(id);
                return true;
            }
            Done::Live => {
                link::lock(&self.fails).remove(id);
                let next = Instant::now() + LIVE_PROBE;
                link::lock(&self.retry).insert(id.clone(), (found, next));
                return true;
            }
            Done::Progress => {
                link::lock(&self.fails).remove(id);
                RETRY
            }
            Done::Retry => RETRY,
            Done::Backoff => {
                let mut fails = link::lock(&self.fails);
                let n = fails.entry(id.clone()).or_insert(0);
                *n = n.saturating_add(1);
                backoff(*n)
            }
        };
        link::lock(&self.retry).insert(id.clone(), (found, Instant::now() + wait));
        false
    }

    /// One discovered sandbox, from fresh reads.
    async fn handle(
        &self,
        deps: &ReconcilerDeps,
        e: &Arc<Enforcer>,
        queue: &KeyedQueue,
        s: &AdoptedSandbox,
    ) -> Result<Done, ReconcileError> {
        Ok(match classify::classify(deps, s).await? {
            Found::ProbeLive => Done::Live,
            // An open create: its settlement links it on that agent's next pass or abandons it,
            // and a sandbox of an abandoned create is sorted again. The pass is asked for here:
            // an adoption cut after it issued its own create op has nothing else to start it.
            Found::OpenCreate(agent) => {
                queue.push(QueueKey::Agent(agent), Instant::now());
                Done::Retry
            }
            // A probe sandbox with the runs unreadable waits.
            Found::ProbeUnknown => Done::Retry,
            // A mapped sandbox whose labels no longer name its mapping's agent and generation is
            // not acknowledged: its agent's pass will forget the mapping, and the sandbox must
            // then be classified again (an orphan), not left classified harmless.
            Found::Linked(sbx) if !names_its_mapping(s, &sbx) => Done::Retry,
            Found::Linked(sbx) => {
                if link::finish_linked(deps, &self.unfinished, &s.observation, &sbx).await? {
                    Done::Ack
                } else {
                    Done::Retry
                }
            }
            // A relink is a permissive write: while the restriction state is unknown it waits,
            // its discovery unacknowledged and the agent's creates held (ENF-011).
            Found::Adopt(_) if !deps.control.admits_relink() => Done::Retry,
            Found::Adopt(rec) => {
                if link::adopt(deps, s, &rec, &self.unfinished).await? {
                    if let Some(id) = &s.observation.sandbox.id
                        && let Ok(Some(row)) = deps.sandboxes.by_sandbox_id(id).await
                    {
                        e.register_link(&row);
                    }
                    queue.push(QueueKey::Agent(rec.agent.id), Instant::now());
                    Done::Ack
                } else {
                    orphan::run(self, deps, e, (s, true)).await?
                }
            }
            Found::Orphan => orphan::run(self, deps, e, (s, false)).await?,
        })
    }
}

/// Whether a listing's labels still name its mapping's agent and generation.
fn names_its_mapping(s: &AdoptedSandbox, sbx: &fort_store::types::SandboxRecord) -> bool {
    s.agent == Some(sbx.agent_id) && s.generation == Some(sbx.generation)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    #[tokio::test]
    async fn rtm_014_a_stuck_leftover_delete_never_holds_a_new_orphans_stop() {
        // contract: RTM-014
        use crate::support::exec::{ExecWorld, FIVE_S, within};
        use crate::support::faults::{Step, ids};
        use fort_store::repos::RuntimeOpRepo as _;
        use fort_store::types::{NewRuntimeOp, OpKind};
        let x = ExecWorld::flaky();
        // A Delete this route left in an earlier lifetime, which cannot be ended now.
        let kind = OpKind::DeleteSandbox;
        let leftover = NewRuntimeOp {
            id: fort_core::runtime::OpId::from_random([44; 16]),
            kind,
            agent_id: None,
            project_id: None,
            generation: None,
            target: "a-leftover".to_owned(),
            payload_digest: [0; 32],
            now: crate::support::at(0),
        };
        x.w.store.issue(leftover).await.unwrap();
        x.faults().fail_at(Step::Finish, u32::MAX);
        // A labelled sandbox of an agent that does not exist: an orphan.
        let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 7));
        obs.labels
            .insert("fort.io/managed-by".to_owned(), "fortd".to_owned());
        obs.labels
            .insert("fort.io/agent".to_owned(), stray.to_string());
        obs.labels
            .insert("fort.io/generation".to_owned(), "1".to_owned());
        x.runtime.inner.oob_add(obs);
        let _h = x.spawn();
        within(
            FIVE_S,
            "the new orphan's quarantine Stop is sent",
            async || !ids(&x, fort_testkit::RuntimeMethod::Stop).is_empty(),
        )
        .await;
    }

    #[tokio::test]
    async fn rtm_014_a_deleted_orphan_is_acked_only_once_its_delete_op_is_settled() {
        // contract: RTM-014
        use crate::support::exec::{ExecWorld, FIVE_S, within};
        use crate::support::faults::Step;
        use fort_store::types::OpKind;
        let x = ExecWorld::flaky();
        let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        let stray = fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(7, 8));
        for (k, v) in [
            ("fort.io/managed-by", "fortd".to_owned()),
            ("fort.io/agent", stray.to_string()),
            ("fort.io/generation", "1".to_owned()),
        ] {
            obs.labels.insert(k.to_owned(), v);
        }
        x.runtime.inner.oob_add(obs.clone());
        let _h = x.spawn();
        within(FIVE_S, "the orphan stopped", async || {
            x.runtime
                .inner
                .sandboxes()
                .iter()
                .any(|s| s.phase == fort_core::runtime::SandboxPhase::Stopped)
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // The Delete goes through, but its op's finish fails once.
        x.faults().fail_at(Step::Finish, 1);
        x.apply_many(1, vec![]).await;
        within(FIVE_S, "deleted and its op settled", async || {
            let open = x.open_ops().await;
            x.runtime.inner.sandboxes().is_empty()
                && open.iter().all(|o| o.kind != OpKind::DeleteSandbox)
        })
        .await;
    }

    #[test]
    fn rtm_014_only_a_changed_identity_or_progress_resets_a_failing_items_backoff() {
        // contract: RTM-014
        use super::Done;
        let a = super::Adoption::default();
        let obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        let id = obs.sandbox.id.clone().unwrap();
        let found = super::DiscoveryId::of(&obs).unwrap();
        let fails = || a.fails.lock().unwrap().get(&id).copied();
        for _ in 0..3 {
            a.record(&id, found.clone(), Done::Backoff);
        }
        // A relist or renumbered copy of the same listing waits out the backoff.
        assert!(!a.claim(&id, &found), "the same identity is no fresh cause");
        // A neutral wait keeps the count.
        a.record(&id, found.clone(), Done::Retry);
        assert_eq!(fails(), Some(3), "a wait is no success");
        // A changed identity while a task runs is refused, and leaves the count alone.
        let mut relabelled = obs.clone();
        relabelled
            .labels
            .insert("fort.io/extra".to_owned(), "x".to_owned());
        let changed = super::DiscoveryId::of(&relabelled).unwrap();
        a.in_flight.lock().unwrap().insert(id.clone());
        assert!(!a.claim(&id, &changed), "a running task refuses the claim");
        assert_eq!(fails(), Some(3));
        a.in_flight.lock().unwrap().remove(&id);
        // Only a changed identity, once taken, starts the count over; so does an answered Stop.
        assert!(a.claim(&id, &changed));
        assert_eq!(fails(), None);
        a.record(&id, changed.clone(), Done::Backoff);
        a.record(&id, changed, Done::Progress);
        assert_eq!(fails(), None, "progress is success");
    }

    #[test]
    fn rtm_014_a_stop_baseline_belongs_to_its_identity_and_incarnation() {
        // contract: RTM-014
        let obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        let found = super::DiscoveryId::of(&obs).unwrap();
        let op = fort_core::runtime::OpId::from_random([9; 16]);
        let b = super::StopBaseline {
            found: found.clone(),
            incarnation: Some(4),
            op,
            reads: 3600,
        };
        assert_eq!(b.counted(Some(&found), Some(4)), (op, 3600));
        // Re-inserted: its counter started over, so its first running read is the retry's.
        assert_eq!(b.counted(Some(&found), Some(5)), (op, 0));
        let mut relabelled = obs;
        relabelled
            .labels
            .insert("fort.io/extra".to_owned(), "x".to_owned());
        let other = super::DiscoveryId::of(&relabelled).unwrap();
        assert_eq!(b.counted(Some(&other), Some(4)), (op, 0));
    }

    #[test]
    fn rtm_014_only_the_newest_item_of_a_sandbox_is_handled() {
        // contract: RTM-014
        let mut obs = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready);
        obs.sandbox.id = Some(fort_core::SandboxId::new("sbx-newest").unwrap());
        let item = |rv| {
            let mut o = obs.clone();
            o.resource_version = rv;
            fort_core::runtime::AdoptedSandbox {
                agent: None,
                generation: None,
                observation: o,
            }
        };
        let picked = super::newest(vec![(1, item(1)), (2, item(2))]);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked.values().next().map(|(n, _)| *n), Some(2));
    }

    #[tokio::test]
    async fn rtm_014_an_orphan_delete_settles_only_its_own_and_only_once_gone() {
        // contract: RTM-014
        use crate::support::exec::ExecWorld;
        use fort_store::repos::RuntimeOpRepo;
        use fort_store::types::{NewRuntimeOp, OpKind, OpState};
        let kind = OpKind::DeleteSandbox;
        for (gone, settled) in [(false, OpState::Abandoned), (true, OpState::Succeeded)] {
            let x = ExecWorld::new();
            let a = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready).sandbox;
            // A replacement under the same name, with its own attempted Delete.
            let mut b = a.clone();
            b.id = Some(fort_core::SandboxId::new("sbx-replacement").unwrap());
            let mut ops = Vec::new();
            for (n, s) in [(45, &a), (46, &b)] {
                let id = fort_core::runtime::OpId::from_random([n; 16]);
                let row = NewRuntimeOp {
                    id,
                    kind,
                    agent_id: None,
                    project_id: None,
                    generation: None,
                    target: s.name.as_str().to_owned(),
                    payload_digest: super::orphan::orphan_digest(kind, s),
                    now: crate::support::at(0),
                };
                x.w.store.issue(row).await.unwrap();
                x.w.store.attempt(id).await.unwrap();
                ops.push(id);
            }
            // Relabelled and still there, or gone: only its own op ends, and succeeds only then.
            super::orphan::settle_deletes(&x.w.deps, &a, gone)
                .await
                .unwrap();
            let state = async |id| {
                RuntimeOpRepo::get(&*x.w.store, id)
                    .await
                    .unwrap()
                    .unwrap()
                    .state
            };
            assert_eq!(state(ops[0]).await, settled, "gone={gone}");
            assert_eq!(
                state(ops[1]).await,
                OpState::Issued,
                "the replacement's stays"
            );
        }
    }

    #[test]
    fn rtm_014_an_orphan_delete_op_belongs_to_its_exact_target() {
        // contract: RTM-014
        use fort_core::runtime::WorkspaceRef;
        use fort_store::types::OpKind;
        let kind = OpKind::DeleteSandbox;
        let a = crate::support::runtime(fort_core::runtime::SandboxPhase::Ready).sandbox;
        let mut other_workspace = a.clone();
        other_workspace.workspace = WorkspaceRef::new("elsewhere").unwrap();
        let mut successor = a.clone();
        successor.id = Some(fort_core::SandboxId::new("sbx-successor").unwrap());
        let digest = |s| super::orphan::orphan_digest(kind, s);
        assert_ne!(
            digest(&a),
            digest(&other_workspace),
            "the workspace is bound"
        );
        assert_ne!(digest(&a), digest(&successor), "the sandbox id is bound");
        assert_eq!(digest(&a), digest(&a.clone()));
    }

    // contract: RTM-014
    #[test]
    fn rtm_014_backoff_doubles_to_five_minutes_and_never_overflows() {
        let waits: Vec<_> = (1..=4).map(super::backoff).collect();
        assert_eq!(waits, [1, 2, 4, 8].map(Duration::from_secs), "1 s doubling");
        assert_eq!(super::backoff(30), Duration::from_mins(5));
        assert_eq!(super::backoff(u32::MAX), Duration::from_mins(5));
        assert_eq!(super::backoff(0), Duration::from_secs(1));
    }
}
