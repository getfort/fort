//! Helpers for the start-up probe cleanup tests (M08e2c): runs left behind by a crashed process,
//! the cleanup as fortd calls it, and what it wrote.

use std::time::Instant;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_reconciler::ProbeMutex;
use fort_store::repos::ProbeRepo;

use super::exec::{ExecWorld, FIVE_S};
use super::probe_world::{ProbeRun, ProbeWorld};

/// Runs `runs` (the first is the world's own, each `(number, agent names)`) deployed, then a
/// crash and a restart up to the point fortd runs the cleanup: nothing in memory, the restriction
/// control attached and ready, the rows, sandboxes and sandbox rows left as they were.
pub async fn leftover(x: ExecWorld, runs: &[(u8, &[&str])]) -> (ProbeWorld, Vec<ProbeRun>) {
    let (n, names) = runs[0];
    let mut w = ProbeWorld::new(x, n, names).await;
    let h = w.start().await;
    w.deploy(&h).await.unwrap();
    let mut more = Vec::new();
    for (n, names) in &runs[1..] {
        let run = w.add_run(*n, names).await;
        h.deploy_probe(run.deployment(), Instant::now() + FIVE_S)
            .await
            .unwrap();
        more.push(run);
    }
    w.crash(h).await;
    w.control_ready().await;
    (w, more)
}

/// `startup_probe_cleanup` over the rows still listed, with a fresh mutex: the number cleaned.
pub async fn startup(w: &ProbeWorld) -> u32 {
    let deps = &w.x.w.deps;
    let runs = deps.probes.leftovers().await.unwrap();
    fort_reconciler::probe::startup_probe_cleanup(
        deps,
        deps.probes.clone(),
        runs,
        ProbeMutex::default(),
        &deps.tasks,
    )
    .await
}

/// Whether any run's rows are still listed.
pub async fn rows_remain(w: &ProbeWorld) -> usize {
    w.x.w.store.leftovers().await.unwrap().len()
}

/// The `probe_cleanup_failed` entries on the system stream: `(attempt, error_kind, runs)`.
pub fn failures(w: &ProbeWorld) -> Vec<(u32, String, Vec<String>)> {
    w.x.bodies(StreamRef::System)
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::ProbeCleanupFailed(p) => Some((
                p.attempt,
                p.error_kind,
                p.probe_ids.iter().map(ToString::to_string).collect(),
            )),
            _ => None,
        })
        .collect()
}
