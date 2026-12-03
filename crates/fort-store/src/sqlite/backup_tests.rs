#![allow(clippy::unwrap_used, reason = "tests fail loudly")]

use super::*;

#[test]
fn backup_name_is_utc() {
    // 2026-11-07T12:00:00Z, with milliseconds that must not round up.
    let at = 1_794_052_800_999;
    let n = name(Db::State, 4, at);
    assert_eq!(n.as_deref(), Some("state-4-20261107T120000Z.db"));
    assert_eq!(
        name(Db::Ledger, 1, 0).as_deref(),
        Some("ledger-1-19700101T000000Z.db")
    );
    assert_eq!(name(Db::State, 4, i64::MAX), None);
}

#[test]
fn parse_name_accepts_only_this_databases_backups() {
    let stamp = "20261107T120000Z";
    assert_eq!(
        parse_name("state-4-20261107T120000Z.db", Db::State),
        Some(stamp)
    );
    for other in [
        "state-4-x.db",
        "state-04-20261107T120000Z.db.tmp",
        "state--20261107T120000Z.db",
        "state-4-20261107T120000Z.db-wal",
        "state-4-20261107X120000Z.db",
        "state-4-2026110T7120000Z.db",
        "ledger-4-20261107T120000Z.db",
        "notes.txt",
        "state-4-é0261107T12000Z.db",
    ] {
        assert_eq!(parse_name(other, Db::State), None, "{other}");
    }
}

#[tokio::test]
async fn publish_never_replaces_a_backup() {
    let dir = std::env::temp_dir().join(format!("fort-m08i1-publish-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (partial, path) = (
        dir.join(".x.partial"),
        dir.join("state-4-20261107T120000Z.db"),
    );
    // Another start published this name while our copy was being made.
    std::fs::write(&partial, b"ours").unwrap();
    std::fs::write(&path, b"theirs").unwrap();
    assert_eq!(
        publish(&partial, &path, &dir).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"theirs");
    assert!(!partial.exists());
    // The name is free: ours is published and the private name is gone.
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&partial, b"ours").unwrap();
    assert_eq!(publish(&partial, &path, &dir).await, Ok(()));
    assert_eq!(std::fs::read(&path).unwrap(), b"ours");
    assert!(!partial.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
