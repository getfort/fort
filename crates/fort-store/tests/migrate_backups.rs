//! M08i1: the pre-migration backups' retention and failure paths (OPS-009, design/11 §3.10).
#![allow(
    clippy::disallowed_methods,
    reason = "tests build old schemas and inspect files with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "migrate/support.rs"]
mod support;

use support::*;

#[tokio::test]
async fn ops_009_failed_check_keeps_old_backups() {
    // contract: OPS-009
    let dir = scratch("keepold");
    let db = state_at(&dir, 4).await;
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let old = backups.join("state-3-20250101T000000Z.db");
    std::fs::write(&old, b"an older good backup").unwrap();
    let err = migrate(&db, &policy(&dir, 1), NOW, &Recorder::failing()).await;
    assert!(err.is_err());
    db.close().await;
    assert_eq!(std::fs::read(&old).unwrap(), b"an older good backup");
    assert_eq!(names(&backups, "state-"), ["state-3-20250101T000000Z.db"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_009_prune_keeps_current_after_clock_rollback() {
    // contract: OPS-009
    let dir = scratch("rollback");
    let db = state_at(&dir, 4).await;
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let future: Vec<String> = (1..=5)
        .map(|d| format!("state-3-2027110{d}T000000Z.db"))
        .collect();
    for f in &future {
        std::fs::write(backups.join(f), b"future").unwrap();
    }
    let out = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    db.close().await;
    let new = backups.join(NEW_NAME);
    assert_eq!(out.backup.as_deref(), Some(new.as_path()));
    assert!(new.exists());
    let mut kept = future[1..].to_vec();
    kept.push(NEW_NAME.to_owned());
    kept.sort();
    assert_eq!(names(&backups, "state-"), kept);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_009_backup_retention_5() {
    // contract: OPS-009
    let dir = scratch("retention");
    let db = state_at(&dir, 4).await;
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let older: Vec<String> = (1..=7)
        .map(|m| format!("state-3-20250{m}01T000000Z.db"))
        .collect();
    for f in &older {
        std::fs::write(backups.join(f), b"old").unwrap();
    }
    let foreign = ["ledger-1-20250101T000000Z.db", "notes.txt"];
    for f in foreign {
        std::fs::write(backups.join(f), b"not ours").unwrap();
    }
    let _ = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    db.close().await;
    let mut kept = older[3..].to_vec();
    kept.push(NEW_NAME.to_owned());
    kept.sort();
    assert_eq!(names(&backups, "state-"), kept);
    for f in foreign {
        assert_eq!(std::fs::read(backups.join(f)).unwrap(), b"not ours");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_009_backup_unwritable_refuses() {
    // contract: OPS-009
    let dir = scratch("unwritable");
    let db = state_at(&dir, 4).await;
    std::fs::write(dir.join("backups"), b"a file, not a directory").unwrap();
    let err = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    assert_eq!(err, Err(StoreError::Io));
    db.close().await;
    assert_eq!(version(&dir.join("state.db")).await, 4);
    assert_eq!(names(&dir, "state-"), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_009_backup_name_collision_keeps_existing() {
    // contract: OPS-009
    let dir = scratch("collision");
    let db = state_at(&dir, 4).await;
    let backups = dir.join("backups");
    std::fs::create_dir_all(&backups).unwrap();
    let taken = backups.join(NEW_NAME);
    std::fs::write(&taken, b"already here").unwrap();
    let err = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    assert_eq!(err, Err(StoreError::Conflict));
    db.close().await;
    assert_eq!(std::fs::read(&taken).unwrap(), b"already here");
    assert_eq!(version(&dir.join("state.db")).await, 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_009_concurrent_starts_keep_a_backup() {
    // contract: OPS-009
    let dir = scratch("concurrent");
    let first = state_at(&dir, 4).await;
    let second = open(&dir.join("state.db")).await;
    let later = TimestampMs::from_millis(NOW.as_millis() + 2_000);
    let keep_one = policy(&dir, 1);
    let (a, b) = tokio::join!(
        migrate(&first, &keep_one, NOW, &NoHooks),
        migrate(&second, &keep_one, later, &NoHooks)
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    first.close().await;
    second.close().await;
    // One start backed up and migrated; the other found the schema current under the lock.
    let made: Vec<PathBuf> = [a.backup, b.backup].into_iter().flatten().collect();
    assert_eq!(made.len(), 1, "{made:?}");
    assert!(made[0].exists());
    let file = made[0].file_name().unwrap().to_str().unwrap().to_owned();
    assert_eq!(names(&dir.join("backups"), "state-"), [file]);
    assert_eq!(version(&dir.join("state.db")).await, shipped());
    let _ = std::fs::remove_dir_all(&dir);
}
