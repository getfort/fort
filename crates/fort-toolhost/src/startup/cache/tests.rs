use super::*;
#[test]
fn startup_capture_and_read_admission_are_nonwaiting() {
    let book = StartupBook::new();
    let a = book.captures.clone().try_acquire_owned().unwrap();
    let b = book.captures.clone().try_acquire_owned().unwrap();
    assert!(book.captures.clone().try_acquire_owned().is_err());
    drop(a);
    drop(b);
    let mut leases = Vec::new();
    for _ in 0..4 {
        leases.push(book.readers.clone().try_acquire_owned().unwrap());
    }
    assert!(book.readers.clone().try_acquire_owned().is_err());
    drop(leases);
    assert_eq!(book.readers.available_permits(), 4);
}

fn key(n: u128) -> AttemptKey {
    AttemptKey {
        id: ToolServerId::from_ulid(ulid::Ulid::from(n)),
        revision: 1,
        hash: SpecHash::from_bytes([1; 32]),
    }
}
fn add(book: &StartupBook, n: u128) {
    let entry = StartupBook::entry(
        key(n),
        ProjectId::from_ulid(ulid::Ulid::from(900)),
        vec![],
        Some(vec![]),
        fort_core::TimestampMs::from_millis(1),
    );
    book.insert(
        entry,
        Some(Rendered {
            lines: vec![crate::container::LogLine {
                stderr: true,
                line: "x".repeat(64000),
            }],
            truncated: false,
            empty: false,
        }),
    );
}
#[tokio::test(start_paused = true)]
async fn startup_eviction_counts_pinned_output_and_active_pruning() {
    let book = StartupBook::new();
    let (_tx, stop) = watch::channel(());
    book.start(stop);
    tokio::task::yield_now().await;
    add(&book, 1);
    let pinned = book.get(&key(1).id).unwrap();
    for n in 2..=65 {
        add(&book, n);
    }
    assert!(pinned.invalid());
    assert!(book.get(&key(1).id).is_none());
    assert!(book.bytes.available_permits() < 4 * 1024 * 1024);
    let before = book.bytes.available_permits();
    drop(pinned);
    assert!(book.bytes.available_permits() > before);
    let held = book.get(&key(65).id).unwrap();
    let weak = Arc::downgrade(&held);
    drop(held);
    tokio::time::advance(Duration::from_secs(1801)).await;
    tokio::task::yield_now().await;
    assert!(
        weak.upgrade().is_none(),
        "pruning must run without a read-triggered sweep"
    );
    assert_eq!(book.bytes.available_permits(), 4 * 1024 * 1024);
    book.close();
    add(&book, 99);
    assert!(book.get(&key(99).id).is_none());
}
