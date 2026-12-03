//! M12a1: the SQLite `ToolSecretRepo` (design/10 §6, design/15 §2.5.3): one row per secret at
//! its latest version, the ledger record in the same transaction, all-or-nothing re-sealing, and
//! no plaintext anywhere on disk (TLH-005). The SQLite run of `conformance_tool_secret` is M12d's
//! (it commits a bundle and lists tool servers through repositories not written yet).
#![allow(
    clippy::disallowed_methods,
    reason = "tests seed other cards' tables and read the files with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "approvals/support/mod.rs"]
mod support;
#[path = "tool_secrets/support.rs"]
mod tool_support;

use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::toolhost::SecretKind;
use fort_store::StoreError;
use fort_store::repos::ToolSecretRepo;
use fort_store::types::{ResealError, SealedBlob, SecretOwner, StoredSecret};
use fort_toolhost::{FileKek, SealedSecrets, SecretValue, ToolSecrets};

use support::{Harness, outbox_kinds};
use tool_support::{
    Records, blob, delete, name, outbox_versions, project, put, relay_token, soft_delete,
    state_dir, tool_server,
};

#[tokio::test]
async fn tool_secret_sqlite_versions() {
    // contract: TLH-005 (persisted only through `ToolSecretRepo`: one row per secret, at its
    // latest version)
    let db = Harness::new().await;
    let (p, secret, reg) = (project(&db, 1).await, name("db-password"), name("reg"));
    assert_eq!(
        put(&db, &p, &secret, SecretKind::Opaque, blob(1, "k"), 1).await,
        Ok(1)
    );
    assert_eq!(
        put(&db, &p, &secret, SecretKind::Opaque, blob(2, "k"), 2).await,
        Ok(2)
    );
    let stored = db.store.get_sealed(&p, &secret).await.unwrap().unwrap();
    let SecretOwner::Secret(meta) = &stored.owner else {
        panic!("a secret")
    };
    assert_eq!(
        (meta.version, meta.kind, &stored.sealed),
        (2, SecretKind::Opaque, &blob(2, "k"))
    );
    let times = (meta.created_at.0, meta.updated_at.0);
    assert_eq!((meta.project, &meta.name, times), (p, &secret, (5, 5)));
    assert_eq!(
        put(&db, &p, &reg, SecretKind::Registry, blob(4, "k"), 1).await,
        Ok(1)
    );
    let listed = db.store.list_meta(&p).await.unwrap();
    let listed: Vec<_> = listed
        .into_iter()
        .map(|m| (m.name, m.version, m.kind))
        .collect();
    let want = [
        (secret.clone(), 2, SecretKind::Opaque),
        (reg, 1, SecretKind::Registry),
    ];
    assert_eq!(listed, want);
    assert!(
        db.store
            .list_meta(&project(&db, 2).await)
            .await
            .unwrap()
            .is_empty()
    );
    delete(&db, &p, &secret).await.unwrap();
    assert_eq!(db.store.get_sealed(&p, &secret).await, Ok(None));
    assert_eq!(delete(&db, &p, &secret).await, Err(StoreError::NotFound));
}

#[tokio::test]
async fn tool_secret_sqlite_reseal() {
    // contract: TLH-005 (`reseal_all` re-seals every secret and relay token under the new KEK,
    // or none of them)
    let db = Harness::new().await;
    let (p, secret) = (project(&db, 1).await, name("db-password"));
    let server = tool_server(&db, &p, &blob(3, "kek1")).await;
    assert_eq!(
        put(&db, &p, &secret, SecretKind::Opaque, blob(2, "kek1"), 1).await,
        Ok(1)
    );
    let sealed = async || {
        db.store
            .get_sealed(&p, &secret)
            .await
            .unwrap()
            .unwrap()
            .sealed
    };
    let refuse_relay = |v: &StoredSecret| match v.owner {
        SecretOwner::RelayToken(_) => Err(ResealError),
        SecretOwner::Secret(_) => Ok(blob(9, "kek2")),
    };
    assert_eq!(
        db.store.reseal_all(&refuse_relay).await,
        Err(StoreError::Corrupt)
    );
    assert_eq!(sealed().await, blob(2, "kek1"));
    assert_eq!(relay_token(&db, &server).await, blob(3, "kek1"));
    let rekey = |v: &StoredSecret| -> Result<SealedBlob, ResealError> {
        Ok(SealedBlob {
            kek_id: "kek2".to_owned(),
            ..v.sealed.clone()
        })
    };
    assert_eq!(db.store.reseal_all(&rekey).await, Ok(2));
    assert_eq!(sealed().await, blob(2, "kek2"));
    assert_eq!(relay_token(&db, &server).await, blob(3, "kek2"));
}

#[tokio::test]
async fn tool_secret_sqlite_refuses_other_sealing() {
    // contract: TLH-005 (a row whose `alg` or `aad_context` is not the one fort-toolhost seals
    // with is never returned or re-sealed; a new put writes the supported pair again)
    let db = Harness::new().await;
    let (p, secret) = (project(&db, 1).await, name("db-password"));
    let keep = |v: &StoredSecret| -> Result<SealedBlob, ResealError> { Ok(v.sealed.clone()) };
    for change in [
        "UPDATE tool_secrets SET aad_context = 'fort/toolsecret/v2'",
        "UPDATE tool_secrets SET alg = 'chacha20-poly1305'",
    ] {
        assert_eq!(
            put(&db, &p, &secret, SecretKind::Opaque, blob(1, "k"), 1).await,
            Ok(1)
        );
        sqlx::query(change).execute(&db.raw).await.unwrap();
        let read = db.store.get_sealed(&p, &secret).await;
        assert_eq!(read, Err(StoreError::Corrupt));
        assert_eq!(db.store.reseal_all(&keep).await, Err(StoreError::Corrupt));
        assert_eq!(
            put(&db, &p, &secret, SecretKind::Opaque, blob(2, "k"), 2).await,
            Ok(2)
        );
        let stored = db.store.get_sealed(&p, &secret).await.unwrap().unwrap();
        assert_eq!(stored.sealed, blob(2, "k"));
        delete(&db, &p, &secret).await.unwrap();
    }
}

#[tokio::test]
async fn tool_secret_sqlite_outbox_same_tx() {
    // contract: TLH-005 (each put and delete writes exactly its record in its transaction; a
    // refused write leaves neither a row nor a record)
    let db = Harness::new().await;
    let (p, secret) = (project(&db, 1).await, name("kube-token"));
    let missing = fort_core::ProjectId::from_ulid(ulid::Ulid::from_parts(9, 9));
    let r = put(&db, &missing, &secret, SecretKind::Opaque, blob(1, "k"), 1).await;
    assert_eq!(r, Err(StoreError::NotFound));
    let gone = project(&db, 2).await;
    soft_delete(&db, &gone).await;
    let r = put(&db, &gone, &secret, SecretKind::Opaque, blob(1, "k"), 1).await;
    assert_eq!(r, Err(StoreError::NotFound));
    assert_eq!(delete(&db, &p, &secret).await, Err(StoreError::NotFound));
    let oversized = SealedBlob {
        ciphertext: vec![0; 65_553],
        ..blob(1, "k")
    };
    let r = put(&db, &p, &secret, SecretKind::Opaque, oversized, 1).await;
    assert!(matches!(r, Err(StoreError::Constraint(_))));
    assert!(outbox_kinds(&db).await.is_empty());
    let kept = project(&db, 3).await;
    assert_eq!(
        put(&db, &kept, &secret, SecretKind::Opaque, blob(1, "k"), 1).await,
        Ok(1)
    );
    soft_delete(&db, &kept).await;
    let r = put(&db, &kept, &secret, SecretKind::Opaque, blob(2, "k"), 2).await;
    assert_eq!(r, Err(StoreError::NotFound));
    assert_eq!(
        put(&db, &p, &secret, SecretKind::Opaque, blob(1, "k"), 1).await,
        Ok(1)
    );
    delete(&db, &p, &secret).await.unwrap();
    let set = "tool_secret_set";
    assert_eq!(outbox_kinds(&db).await, [set, set, "tool_secret_deleted"]);
}

#[tokio::test]
async fn tlh_005_store_scan() {
    // contract: TLH-005 (design/15 §7 `rtm_005_store_scan`, tool-secret half: marker values set
    // through the real store and KEK appear in no byte of state.db, its WAL or a copy of it; the
    // store asks for the right record of each put and delete)
    let db = Harness::new().await;
    let kek = Arc::new(FileKek::from_test_bytes(&[0x5a; 32]));
    let secrets = SealedSecrets::new(Arc::new(db.store.clone()), kek, Arc::new(Records));
    let (p, by) = (project(&db, 1).await, ActorRef::system());
    let (opaque, password) = ("MARKER-opaque-7f3a9c", "MARKER-password-41d2e8");
    let registry = format!(r#"{{"server":"ghcr.io","username":"bot","password":"{password}"}}"#);
    for (n, kind, value) in [
        ("kube-token", SecretKind::Opaque, opaque.to_owned()),
        ("kube-token", SecretKind::Opaque, opaque.to_owned()),
        ("registry", SecretKind::Registry, registry),
    ] {
        let value = SecretValue::new(value.into_bytes());
        secrets.put(&p, &name(n), kind, value, &by).await.unwrap();
    }
    secrets
        .put(
            &p,
            &name("gone"),
            SecretKind::Opaque,
            SecretValue::new(vec![1]),
            &by,
        )
        .await
        .unwrap();
    secrets.delete(&p, &name("gone"), &by).await.unwrap();
    let set = "tool_secret_set";
    assert_eq!(
        outbox_kinds(&db).await,
        [set, set, set, set, "tool_secret_deleted"]
    );
    let dir = state_dir(&db).await;
    let copy = dir.join("copy.db");
    let vacuum = sqlx::query("VACUUM INTO ?").bind(copy.to_str().unwrap());
    vacuum.execute(&db.raw).await.unwrap();
    let wal = std::fs::metadata(dir.join("state.db-wal")).unwrap();
    assert!(wal.len() > 0, "the writes are still in the WAL");
    let mut scanned = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        for marker in [opaque, password] {
            let found = bytes.windows(marker.len()).any(|w| w == marker.as_bytes());
            assert!(!found, "{} holds a marker", path.display());
        }
        scanned += 1;
    }
    // state.db, its WAL and shared memory, ledger.db and its files, and the copy.
    assert!(scanned >= 4, "scanned {scanned} files");
}

#[tokio::test]
async fn tool_secret_outbox_rows_are_payload_version_2() {
    // contract: LED-009 (the outbox's `payload_version` column is each draft's own version: 2 for
    // a tool-secret record, 1 for a kind still at 1)
    use fort_store::repos::{ApprovalRepo as _, LedgerOutboxRepo as _};
    use support::fixtures::{approval, draft, world};
    let db = Harness::new().await;
    let w = world(&db, false).await;
    let _ = db.open(&approval(&w, 1, 4), &[draft()]).await.unwrap();
    let (p, secret) = (project(&db, 7).await, name("db-password"));
    put(&db, &p, &secret, SecretKind::Opaque, blob(1, "k"), 1)
        .await
        .unwrap();
    delete(&db, &p, &secret).await.unwrap();
    let rows = outbox_versions(&db).await;
    let secret_rows = rows
        .iter()
        .filter(|(k, _)| k.starts_with("tool_secret_"))
        .count();
    assert_eq!(secret_rows, 2, "{rows:?}");
    assert!(
        rows.iter().any(|(k, _)| k == draft().kind().as_str()),
        "{rows:?}"
    );
    for (kind, version) in &rows {
        let want = if kind.starts_with("tool_secret_") {
            2
        } else {
            1
        };
        assert_eq!(*version, want, "{kind}");
    }
    let drafts: Vec<(String, i64)> = db
        .pending(100)
        .await
        .unwrap()
        .iter()
        .map(|i| {
            (
                i.draft.kind().as_str().to_owned(),
                i64::from(i.draft.body().payload_version()),
            )
        })
        .collect();
    assert_eq!(drafts, rows, "the column matches each draft");
}
