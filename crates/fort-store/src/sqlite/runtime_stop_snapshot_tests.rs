//! Pause the real journal exactly between its base-row and context SELECTs.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::repos::RuntimeOpRepo;
use crate::sqlite::{Db, SqliteDb, SqliteOptions};
use crate::types::StopSettlementBasis;
use fort_core::Generation;

#[tokio::test]
async fn rtm_011_journal_snapshot_survives_concurrent_finish_refinement_and_purge() {
    // contract: RTM-011
    let SnapshotFixture {
        state,
        ledger,
        store,
        dir,
        id,
    } = snapshot_fixture().await.unwrap();
    let interrupted = StopSettlementV1 {
        outcome: OpOutcome::Failed("answer_lost".to_owned()),
        basis: StopSettlementBasis::CallInterrupted,
        returned: None,
        return_pending: false,
    };
    let observed = StopSettlementV1 {
        outcome: OpOutcome::Succeeded,
        basis: StopSettlementBasis::ObservedStopped {
            at: TimestampMs::from_millis(3),
        },
        returned: None,
        return_pending: false,
    };
    for phase in 0..3 {
        snapshot_transition(&store, id, phase, &interrupted, &observed)
            .await
            .unwrap();
    }
    state.close().await;
    ledger.close().await;
    std::fs::remove_dir_all(dir).unwrap();
}

type FixtureResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct SnapshotFixture {
    state: Arc<SqliteDb>,
    ledger: Arc<SqliteDb>,
    store: SqliteStore,
    dir: std::path::PathBuf,
    id: OpId,
}

async fn snapshot_fixture() -> FixtureResult<SnapshotFixture> {
    static MIGRATIONS: sqlx::migrate::Migrator = sqlx::migrate!("migrations/state");
    let dir = std::env::temp_dir().join(format!("fort-stop-snapshot-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let state = Arc::new(
        SqliteDb::open(Db::State, &dir.join("state.db"), &SqliteOptions::default()).await?,
    );
    MIGRATIONS.run(state.writer()).await?;
    let ledger = Arc::new(
        SqliteDb::open(
            Db::Ledger,
            &dir.join("ledger.db"),
            &SqliteOptions::default(),
        )
        .await?,
    );
    let store = SqliteStore::new(state.clone(), ledger.clone())?;
    let context = super::super::runtime_stop_codec_tests::context();
    let id = OpId::from_random([77; 16]);
    store
        .issue_stop(
            NewRuntimeOp {
                id,
                kind: OpKind::StopSandbox,
                agent_id: None,
                project_id: None,
                generation: Some(Generation::FIRST),
                target: context.target.sandbox.name.as_str().to_owned(),
                payload_digest: context.target.stop_payload_digest(),
                now: TimestampMs::from_millis(1),
            },
            context,
        )
        .await?;
    store.attempt(id).await?;
    Ok(SnapshotFixture {
        state,
        ledger,
        store,
        dir,
        id,
    })
}

async fn snapshot_transition(
    store: &SqliteStore,
    id: OpId,
    phase: usize,
    interrupted: &StopSettlementV1,
    observed: &StopSettlementV1,
) -> FixtureResult {
    let (arrived, at) = tokio::sync::oneshot::channel();
    let (go, release) = tokio::sync::oneshot::channel();
    let reader = store.clone();
    let read = tokio::spawn(SNAPSHOT_BOUNDARY.scope(
        Mutex::new(Some((arrived, release))),
        async move {
            if phase == 1 {
                reader
                    .unsettled_writes(TimestampMs::from_millis(0))
                    .await
                    .map(|rows| (None, Some(rows)))
            } else {
                reader.stop_journal(id).await.map(|row| (row, None))
            }
        },
    ));
    tokio::time::timeout(Duration::from_secs(5), at).await??;
    publish_transition(store, id, phase, interrupted, observed).await?;
    go.send(())
        .map_err(|()| "snapshot reader dropped before release")?;
    let (old, scan) = read.await??;
    if phase == 1 {
        let scan = scan.ok_or("missing snapshot scan")?;
        assert_eq!(scan.len(), 1);
        let row = scan.first().ok_or("missing snapshot scan row")?;
        assert_eq!((row.id, row.state), (id, OpState::Failed));
        return Ok(());
    }
    let old = old.ok_or("missing original snapshot row")?;
    assert_eq!(
        old.op.state,
        *[OpState::Issued, OpState::Failed, OpState::Succeeded]
            .get(phase)
            .ok_or("invalid snapshot phase")?
    );
    assert_eq!(
        &old.settlement,
        [None, Some(interrupted.clone()), Some(observed.clone())]
            .get(phase)
            .ok_or("invalid settlement phase")?
    );
    if phase == 2 {
        assert_eq!(store.stop_journal(id).await?, None);
    }
    Ok(())
}

async fn publish_transition(
    store: &SqliteStore,
    id: OpId,
    phase: usize,
    interrupted: &StopSettlementV1,
    observed: &StopSettlementV1,
) -> FixtureResult {
    match phase {
        0 => {
            store
                .finish_stop(id, None, interrupted.clone(), TimestampMs::from_millis(2))
                .await?;
        }
        1 => {
            store
                .finish_stop(
                    id,
                    Some(interrupted.clone()),
                    observed.clone(),
                    TimestampMs::from_millis(3),
                )
                .await?;
        }
        _ => {
            assert_eq!(
                store
                    .purge_final_before(TimestampMs::from_millis(9), 1)
                    .await?,
                1
            );
        }
    }
    Ok(())
}
