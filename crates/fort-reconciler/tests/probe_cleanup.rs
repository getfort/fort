//! The start-up probe cleanup (M08e2c, design/06 §3.5.1; R89, R97, R101, STP-006): runs a
//! crashed process left behind are taken down with the executor's own steps before the
//! reconciler starts, the rows last, and only the exact run's resources.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::{Runtime, SandboxPhase};
use fort_testkit::RuntimeMethod as M;
use support::exec::{Event, ExecWorld, FIVE_S, within};
use support::faults::sref;
use support::probe_cleanup::{failures, leftover, rows_remain, startup};

#[tokio::test]
async fn probe_cleanup_runs_executor_steps() {
    // contract: R89
    let (w, more) = leftover(ExecWorld::new(), &[(1, &["probe-a"]), (2, &["probe-b"])]).await;
    assert_eq!(rows_remain(&w).await, 2);
    assert_eq!(startup(&w).await, 2, "both runs are cleaned");
    assert_eq!(rows_remain(&w).await, 0, "the rows go");
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    let ev = w.x.log.all();
    for (agent, sandbox) in [
        (w.agent("probe-a"), "probe-a"),
        (more[0].agent("probe-b"), "probe-b"),
    ] {
        let kinds = w.x.kinds(agent.id);
        for want in ["deploy_requested", "deployed", "sandbox_deleted"] {
            assert!(kinds.iter().any(|k| k == want), "{sandbox}: {kinds:?}");
        }
        assert!(ev.contains(&Event::Remove(agent.id)), "{ev:#?}");
    }
    let removed = w.host.removed.lock().unwrap().clone();
    assert_eq!(removed.len(), 2, "each run's container goes once");
    assert!(removed.contains(&w.probe_id) && removed.contains(&more[0].probe_id));
    assert_eq!(
        *w.host.rows_at_removal.lock().unwrap(),
        vec![true, true],
        "the rows are removed last, after the containers"
    );
    assert!(w.x.open_ops().await.is_empty());
}

#[tokio::test]
async fn stp_006_probe_cleanup_before_spawn_supervised() {
    // contract: STP-006
    let (w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    let sbx = w.live("probe-a").await.unwrap();
    let key = w.x.sandbox_key(w.agent("probe-a").id).await;
    // The cleanup is held inside the delete, with no worker running.
    w.x.runtime.block(M::Delete, Some(&key));
    let task = tokio::spawn({
        let (deps, probes) = (w.x.w.deps.clone(), w.x.w.deps.probes.clone());
        async move {
            let runs = probes.leftovers().await.unwrap();
            fort_reconciler::probe::startup_probe_cleanup(
                &deps,
                probes,
                runs,
                fort_reconciler::ProbeMutex::default(),
                &deps.tasks,
            )
            .await
        }
    });
    w.x.held(M::Delete, 1).await;
    // A stop reaches the leftover sandbox through the enforcer, which learned the run at start.
    w.x.stop(StopScope::All, 1);
    within(FIVE_S, "the leftover sandbox is stopped", async || {
        w.x.runtime
            .inner
            .get_agent(&sref(&sbx))
            .await
            .unwrap()
            .is_some_and(|o| o.phase == SandboxPhase::Stopped)
    })
    .await;
    w.x.runtime.release(M::Delete, Some(&key));
    assert_eq!(task.await.unwrap(), 1);
    assert_eq!(rows_remain(&w).await, 0);
}

#[tokio::test]
async fn probe_label_canonical_match_cleanup() {
    // contract: R101
    // A lowercase label still names the run: the sandbox is deleted.
    let (w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    *w.label.lock().unwrap() = Some(w.probe_id.to_string().to_lowercase());
    assert_eq!(startup(&w).await, 1);
    assert!(w.x.runtime.inner.sandboxes().is_empty());
    assert_eq!(rows_remain(&w).await, 0);
    // A value that does not parse as a run id never matches: nothing is deleted, the rows stay
    // and the attempt is recorded as failed.
    let (w, _) = leftover(ExecWorld::new(), &[(1, &["probe-a"])]).await;
    *w.label.lock().unwrap() = Some("not-a-run".to_owned());
    assert_eq!(startup(&w).await, 0);
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1, "never deleted");
    assert_eq!(rows_remain(&w).await, 1);
    assert_eq!(failures(&w).len(), 1);
    // Another run's id never matches either.
    let (w, other) = leftover(ExecWorld::new(), &[(1, &["probe-a"]), (2, &["probe-b"])]).await;
    *w.label.lock().unwrap() = Some(other[0].probe_id.to_string());
    // The attempt fails (run A's sandbox is not its own), but run B, whose label it is, is cleaned.
    assert_eq!(startup(&w).await, 0);
    assert_eq!(w.x.runtime.inner.sandboxes().len(), 1);
    assert_eq!(rows_remain(&w).await, 1);
    assert!(w.live("probe-a").await.is_some(), "run A's sandbox stays");
}
