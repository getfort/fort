use super::*;
use crate::container::startup_test_io::{Observations, ObservedIo};
use std::sync::{Arc, atomic::Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[tokio::test]
async fn startup_io_budget_is_error_not_eof() {
    let (client, mut peer) = tokio::io::duplex(64);
    let seen = Arc::new(Observations::default());
    let mut io = BudgetIo::new(ObservedIo {
        inner: client,
        seen: seen.clone(),
    });
    let writer = async {
        let _ = peer.write_all(&vec![1; 256 * 1024 + 1]).await;
    };
    let reader = async {
        let mut buffer = vec![0; 32 * 1024];
        let mut total = 0;
        while let Ok(count) = io.read(&mut buffer).await {
            assert!(count > 0);
            total += count;
        }
        assert_eq!(total, 256 * 1024);
        drop(io);
    };
    tokio::join!(writer, reader);
    assert!(seen.max_read.load(Ordering::SeqCst) <= 8192);
    assert_eq!(seen.read.load(Ordering::SeqCst), 256 * 1024);
    assert!(seen.dropped.load(Ordering::SeqCst));
}
