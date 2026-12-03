use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

#[tokio::test]
async fn drain_refuses_new_mutations() {
    let drain = Drain::default();
    let ran = Arc::new(AtomicBool::new(false));
    assert_eq!(drain.drain(Duration::from_millis(10)).await, 0);
    let flag = Arc::clone(&ran);
    let r = drain
        .spawned(async move {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await;
    assert_eq!(r, Err(ApiError::ShuttingDown));
    assert!(
        !ran.load(Ordering::SeqCst),
        "nothing is spawned once draining"
    );
    assert!(drain.closing().is_cancelled(), "streams see the drain");
}

#[tokio::test]
async fn drain_waits_for_spawned_apply() {
    let drain = Drain::default();
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    // The RPC's own future is dropped (a deadline): the task goes on and is awaited by drain.
    let d = drain.clone();
    let pending = tokio::spawn(async move {
        d.spawned(async move {
            let _ = wait.await;
            Ok(7)
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    pending.abort();
    let waiter = {
        let d = drain.clone();
        tokio::spawn(async move { d.drain(Duration::from_secs(5)).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !waiter.is_finished(),
        "the drain waits for the running mutation"
    );
    let _ = go.send(());
    assert_eq!(waiter.await.unwrap(), 0);
}

#[tokio::test]
async fn drain_counts_overruns() {
    let drain = Drain::default();
    let d = drain.clone();
    let pending = tokio::spawn(async move {
        d.spawned(std::future::pending::<Result<(), ApiError>>())
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(drain.drain(Duration::from_millis(50)).await, 1);
    pending.abort();
}

#[tokio::test]
async fn admitted_mutation_is_counted_by_the_drain() {
    // Gate 3 round 1: admission and the drain's close are atomic. A mutation admitted before
    // the drain closes is counted even before its task exists, and none is admitted after.
    let drain = Drain::default();
    let admitted = drain.admit().unwrap();
    assert_eq!(
        drain.drain(Duration::from_millis(20)).await,
        1,
        "the admission is waited for"
    );
    assert!(matches!(drain.admit(), Err(ApiError::ShuttingDown)));
    let r = admitted.run(async { Ok(1) }).await;
    assert_eq!(r, Ok(1), "an admitted mutation still runs to completion");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_mutation_starts_after_the_drain_returns() {
    let drain = Drain::default();
    let done = Arc::new(AtomicBool::new(false));
    let late = Arc::new(AtomicBool::new(false));
    let mut spawners = Vec::new();
    for _ in 0..8 {
        let (d, done, late) = (drain.clone(), Arc::clone(&done), Arc::clone(&late));
        spawners.push(tokio::spawn(async move {
            loop {
                let (done, late) = (Arc::clone(&done), Arc::clone(&late));
                let r = d
                    .spawned(async move {
                        if done.load(Ordering::SeqCst) {
                            late.store(true, Ordering::SeqCst);
                        }
                        tokio::task::yield_now().await;
                        Ok(())
                    })
                    .await;
                if r.is_err() {
                    return;
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(drain.drain(Duration::from_secs(5)).await, 0);
    done.store(true, Ordering::SeqCst);
    for s in spawners {
        s.await.unwrap();
    }
    assert!(
        !late.load(Ordering::SeqCst),
        "a mutation started after the drain returned"
    );
}
