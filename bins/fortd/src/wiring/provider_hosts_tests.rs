//! The provider host lookup's refresh loop: at once, then every 2 s, until shutdown.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

#[tokio::test(start_paused = true)]
async fn loop_refreshes_every_two_seconds_and_stops_on_shutdown() {
    let count = Arc::new(AtomicUsize::new(0));
    let token = CancellationToken::new();
    let counted = count.clone();
    let run = tokio::spawn(refresh_loop(
        move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async {}
        },
        REFRESH_EVERY,
        token.clone(),
    ));
    tokio::task::yield_now().await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the first refresh runs at start"
    );
    tokio::time::sleep(Duration::from_millis(1_900)).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count.load(Ordering::SeqCst), 2, "then every 2 s");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(count.load(Ordering::SeqCst), 4);
    token.cancel();
    run.await.unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(count.load(Ordering::SeqCst), 4, "nothing after shutdown");
}
