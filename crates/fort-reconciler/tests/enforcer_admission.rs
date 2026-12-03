//! A last unrelated await is not permission to cross a newer restriction.
mod support;
use fort_core::runtime::{OpId, Runtime, RuntimeError};
use fort_testkit::RuntimeMethod as M;
use support::exec::{ExecWorld, FIVE_S, within};
use support::faults::sref;

#[derive(Clone, Copy)]
enum Hold {
    Unknown,
    Global,
    Ungoverned,
}

type FixtureResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn final_admission(start: bool, hold: Hold) -> FixtureResult {
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready()).await??;
    let agent = agents.first().ok_or("missing running fixture agent")?;
    let sandbox = sref(&x.live(agent.id).await);
    let d = support::enforcer::deployment(agent);
    let runtime = x.w.deps.runtime.clone();
    let (arrived, at) = tokio::sync::oneshot::channel();
    let (go, stage) = tokio::sync::oneshot::channel();
    let caller = tokio::spawn(async move {
        // Staging/journal work after the planner's admission check. The wrapper
        // must recheck at the actual Runtime boundary, for fresh calls and replays.
        arrived
            .send(())
            .map_err(|()| "stage entry receiver dropped")?;
        stage.await?;
        let op = OpId::from_random([52; 16]);
        let result = if start {
            runtime.start(&sandbox, op).await
        } else {
            runtime.update_policy(&sandbox, &d, 1, op).await.map(|_| ())
        };
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(result)
    });
    at.await?;
    establish_hold(&x, hold).await?;
    go.send(()).map_err(|()| "held caller dropped")?;
    assert!(tokio::time::timeout(FIVE_S, caller).await???.is_err());
    let method = if start { M::Start } else { M::UpdatePolicy };
    assert!(
        x.runtime.entered(method).is_empty(),
        "held write reached underlying Runtime"
    );
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait()).await?;
    Ok(())
}

#[tokio::test]
async fn enf_011_update_rechecks_unknown_global_and_governance_at_final_boundary() {
    // contract: ENF-011
    for hold in [Hold::Unknown, Hold::Global, Hold::Ungoverned] {
        final_admission(false, hold).await.unwrap();
    }
}
#[tokio::test]
async fn enf_011_start_rechecks_unknown_global_and_governance_at_final_boundary() {
    // contract: ENF-011
    for hold in [Hold::Unknown, Hold::Global, Hold::Ungoverned] {
        final_admission(true, hold).await.unwrap();
    }
}

async fn establish_hold(x: &ExecWorld, hold: Hold) -> FixtureResult {
    match hold {
        Hold::Unknown | Hold::Global => {
            // Prevent a paired healthy poll from restoring knowledge during this trace.
            x.runtime.block(M::Info, None);
            within(
                FIVE_S,
                "poll held before its paired observation",
                async || x.runtime.waiting(M::Info) > 0,
            )
            .await;
            if matches!(hold, Hold::Unknown) {
                x.runtime.inner.fail_next(
                    M::GlobalPolicyActive,
                    RuntimeError::Unavailable {
                        retry_after: std::time::Duration::ZERO,
                    },
                    1,
                );
                assert!(x.w.deps.runtime.global_policy_active().await.is_err());
            } else {
                x.runtime.inner.oob_set_global_policy(true);
                assert!(x.w.deps.runtime.global_policy_active().await?);
            }
        }
        Hold::Ungoverned => {
            let mut info = x.runtime.inner.info().await?;
            info.governed = false;
            info.missing = vec!["middleware".to_owned()];
            x.runtime.inner.set_info(info);
            assert!(!x.w.deps.runtime.info().await?.governed);
        }
    }
    Ok(())
}
