// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

use async_trait::async_trait;
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, TimestampMs, ToolsRecord};
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName};
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::repos::ToolSecretRepo;
use fort_store::types::{ResealError, SealedBlob, SecretOwner, StoredSecret};

use super::{SealedSecrets, SecretRecords};
use crate::secrets::{FileKek, Kek, RevealKey, SecretError, SecretValue, ToolSecrets};

type Rows = BTreeMap<(ProjectId, SecretName), StoredSecret>;

/// `ToolSecretRepo` over a map, refusing a version it was not sealed for as the real stores do
/// (`Conflict`, nothing written). `race`, when set, is a winner row the next `put_sealed` stores
/// first, as a second writer committing between this put's read and its write would. `records`
/// counts the ledger records of the writes it accepted. `gate`, when set, holds the first write:
/// it signals its first `Notify` when that write starts and waits for the second before writing.
#[derive(Default)]
struct MapRepo {
    rows: Mutex<Rows>,
    race: Mutex<Option<StoredSecret>>,
    records: Mutex<usize>,
    gate: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

fn meta(s: &StoredSecret) -> SecretMeta {
    match &s.owner {
        SecretOwner::Secret(m) => m.clone(),
        SecretOwner::RelayToken(_) => panic!("only secrets here"),
    }
}

#[async_trait]
#[allow(clippy::too_many_arguments, reason = "the trait's signature")]
impl ToolSecretRepo for MapRepo {
    async fn put_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
        kind: SecretKind,
        s: &SealedBlob,
        version: u32,
        by: &ActorRef,
        _: ToolsRecord,
        _: Option<&fort_store::types::RequestKey>,
    ) -> Result<u32, StoreError> {
        let gate = self.gate.lock().unwrap().take();
        if let Some((entered, release)) = gate {
            entered.notify_one();
            release.notified().await;
        }
        let mut rows = self.rows.lock().unwrap();
        if let Some(winner) = self.race.lock().unwrap().take() {
            let m = meta(&winner);
            rows.insert((m.project, m.name), winner);
        }
        let old = rows.get(&(*p, n.clone())).map_or(0, |s| meta(s).version);
        if old + 1 != version {
            return Err(StoreError::Conflict);
        }
        let (project, name, by, at) = (*p, n.clone(), by.clone(), TimestampMs(0));
        let (created_by, updated_by, created_at, updated_at) = (by.clone(), by, at, at);
        let m = SecretMeta {
            project,
            name,
            kind,
            version,
            created_by,
            updated_by,
            created_at,
            updated_at,
        };
        let stored = StoredSecret {
            owner: SecretOwner::Secret(m),
            sealed: s.clone(),
        };
        rows.insert((*p, n.clone()), stored);
        *self.records.lock().unwrap() += 1;
        Ok(version)
    }

    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError> {
        Ok(self.rows.lock().unwrap().get(&(*p, n.clone())).cloned())
    }

    async fn list_meta(&self, p: &ProjectId) -> Result<Vec<SecretMeta>, StoreError> {
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .values()
            .map(meta)
            .filter(|m| m.project == *p)
            .collect())
    }

    async fn delete(
        &self,
        p: &ProjectId,
        n: &SecretName,
        _: &ActorRef,
        _: ToolsRecord,
    ) -> Result<(), StoreError> {
        let removed = self.rows.lock().unwrap().remove(&(*p, n.clone()));
        removed.map(|_| ()).ok_or(StoreError::NotFound)
    }

    async fn reseal_all(
        &self,
        _: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError> {
        Err(StoreError::NotImplemented)
    }
}

/// Records on the `system` stream: the store only passes them on (the SQLite tests check the
/// kinds it asks for).
struct TestRecords;

fn draft() -> Result<ToolsRecord, SecretError> {
    let stream = StreamId::new("system").map_err(|_| SecretError::Store)?;
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(stream, TimestampMs(1), Actor::System {}, None, body)
        .map_err(|_| SecretError::Store)
}

impl SecretRecords for TestRecords {
    fn set(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: u32,
        _: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        draft()
    }

    fn deleted(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        draft()
    }
}

type Store = SealedSecrets<MapRepo, FileKek>;

fn setup(repo: MapRepo) -> (Arc<MapRepo>, Store) {
    let (repo, kek) = (Arc::new(repo), Arc::new(FileKek::from_bytes(&[7; 32])));
    (
        repo.clone(),
        SealedSecrets::new(repo, kek, Arc::new(TestRecords)),
    )
}

fn project(n: u64) -> ProjectId {
    ProjectId::from_ulid(ulid::Ulid::from_parts(1, n.into()))
}

fn name(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

/// A winner row for `n` in project 1: `v` sealed by the store's KEK for `version`, under that
/// version's AAD, so it is a valid row of its own.
fn winner(n: &str, version: u32, v: &[u8]) -> StoredSecret {
    let (by, at, kind) = (ActorRef::system(), TimestampMs(0), SecretKind::Opaque);
    let aad = super::super::aad::aad(&project(1), &name(n), version, kind);
    let sealed = FileKek::from_bytes(&[7; 32]).seal(&aad, v).unwrap();
    let m = SecretMeta {
        project: project(1),
        name: name(n),
        kind,
        version,
        created_by: by.clone(),
        updated_by: by,
        created_at: at,
        updated_at: at,
    };
    StoredSecret {
        owner: SecretOwner::Secret(m),
        sealed: super::super::aad::to_blob(sealed),
    }
}

async fn put(s: &Store, n: &str, kind: SecretKind, v: &[u8]) -> Result<SecretMeta, SecretError> {
    let value = SecretValue::new(v.to_vec());
    s.put(&project(1), &name(n), kind, value, &ActorRef::system())
        .await
}

async fn reveal(s: &Store, n: &str) -> Result<(Vec<u8>, u32), SecretError> {
    let (v, version) = s.reveal(&project(1), &name(n), &RevealKey::new()).await?;
    Ok((v.expose().to_vec(), version))
}

#[tokio::test]
async fn secret_value_debug_redacted() {
    // contract: SEC-002 (no value in `Debug` of a value, the KEK, the key or an error)
    const MARK: &[u8] = b"hunter2-marker";
    let v = SecretValue::new(MARK.to_vec());
    assert_eq!(format!("{v:?}"), "[redacted]");
    let shown = format!("{:?}", FileKek::from_bytes(&[0x41; 32]));
    assert!(shown.starts_with("FileKek { id: ") && !shown.contains("AAAA"));
    assert_eq!(format!("{:?}", RevealKey::new()), "RevealKey");
    // Errors of real calls whose inputs carry the marker.
    let (repo, s) = setup(MapRepo::default());
    let big = MARK.repeat(64 * 1024 / MARK.len() + 1);
    let too_large = put(&s, "big", SecretKind::Opaque, &big).await.map(|_| ());
    let registry = br#"{"server":"hunter2-marker"}"#;
    let invalid = put(&s, "reg", SecretKind::Registry, registry)
        .await
        .map(|_| ());
    put(&s, "db", SecretKind::Opaque, MARK).await.unwrap();
    *repo.race.lock().unwrap() = Some(winner("db", 2, MARK));
    let lost = put(&s, "db", SecretKind::Opaque, MARK).await.map(|_| ());
    let other = Arc::new(FileKek::from_bytes(&[8; 32]));
    let elsewhere = SealedSecrets::new(repo, other, Arc::new(TestRecords));
    let key = RevealKey::new();
    let wrong_kek = elsewhere
        .reveal(&project(1), &name("db"), &key)
        .await
        .map(|_| ());
    assert!(
        matches!(too_large, Err(SecretError::TooLarge)),
        "{too_large:?}"
    );
    assert!(
        matches!(invalid, Err(SecretError::InvalidRegistry)),
        "{invalid:?}"
    );
    assert!(matches!(lost, Err(SecretError::Store)), "{lost:?}");
    assert!(
        matches!(wrong_kek, Err(SecretError::Decrypt)),
        "{wrong_kek:?}"
    );
    for e in [too_large, invalid, lost, wrong_kek]
        .into_iter()
        .filter_map(Result::err)
    {
        assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
    }
}

#[tokio::test]
async fn tool_secret_store_round_trip_and_versions() {
    // contract: TLH-005 (only sealed bytes reach the repository; reveal opens the latest version)
    let (repo, s) = setup(MapRepo::default());
    let first = put(&s, "db", SecretKind::Opaque, b"one").await.unwrap();
    assert_eq!((first.version, first.kind), (1, SecretKind::Opaque));
    let stored = repo
        .get_sealed(&project(1), &name("db"))
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.sealed.ciphertext.windows(3).any(|w| w == b"one"));
    assert_eq!(
        put(&s, "db", SecretKind::Opaque, b"two")
            .await
            .unwrap()
            .version,
        2
    );
    assert_eq!(reveal(&s, "db").await.unwrap(), (b"two".to_vec(), 2));
    let registry = br#"{"server":"ghcr.io","username":"u","password":"p"}"#;
    let third = put(&s, "db", SecretKind::Registry, registry).await.unwrap();
    assert_eq!((third.version, third.kind), (3, SecretKind::Registry));
    assert_eq!(reveal(&s, "db").await.unwrap(), (registry.to_vec(), 3));
    assert_eq!(s.list(&project(1)).await.unwrap(), vec![third]);
    assert!(s.list(&project(2)).await.unwrap().is_empty());
    let by = ActorRef::system();
    s.delete(&project(1), &name("db"), &by).await.unwrap();
    let again = s.delete(&project(1), &name("db"), &by).await;
    assert!(matches!(again, Err(SecretError::NotFound)));
    assert!(matches!(reveal(&s, "db").await, Err(SecretError::NotFound)));
}

#[tokio::test]
async fn tool_secret_store_limits_and_registry_shape() {
    // contract: TLH-005 (design/10 §2.3 limits: 64 KiB per value, 256 secrets per project)
    let (repo, s) = setup(MapRepo::default());
    put(&s, "max", SecretKind::Opaque, &vec![b'x'; 64 * 1024])
        .await
        .unwrap();
    let over = put(&s, "over", SecretKind::Opaque, &vec![b'x'; 64 * 1024 + 1]).await;
    assert!(matches!(over, Err(SecretError::TooLarge)));
    for bad in [
        &br#"{"server":"s","username":"u"}"#[..],
        br#"{"server":"s","username":"u","password":"p","extra":"x"}"#,
        br#"{"server":"s","username":"u","password":7}"#,
        br#"["s","u","p"]"#,
        b"not json",
    ] {
        let r = put(&s, "reg", SecretKind::Registry, bad).await;
        let shown = String::from_utf8_lossy(bad);
        assert!(matches!(r, Err(SecretError::InvalidRegistry)), "{shown}");
    }
    for i in 1..256 {
        put(&s, &format!("s{i}"), SecretKind::Opaque, b"v")
            .await
            .unwrap();
    }
    let full = put(&s, "one-more", SecretKind::Opaque, b"v").await;
    assert!(matches!(full, Err(SecretError::TooLarge)));
    // An existing name in a full project can still be set.
    put(&s, "s1", SecretKind::Opaque, b"v2").await.unwrap();
    assert_eq!(repo.rows.lock().unwrap().len(), 256);
}

#[tokio::test]
async fn tool_secret_store_refuses_a_version_it_did_not_seal() {
    // contract: TLH-005 (a put that loses a race is refused by the store before any write: the
    // winner's valid row stays, and no record is written for the refused put)
    let (repo, s) = setup(MapRepo::default());
    put(&s, "db", SecretKind::Opaque, b"one").await.unwrap();
    // Another writer commits version 2 between this put's read (1) and its write (sealed for 2).
    *repo.race.lock().unwrap() = Some(winner("db", 2, b"winner"));
    let r = put(&s, "db", SecretKind::Opaque, b"loser").await;
    assert!(matches!(r, Err(SecretError::Store)), "{r:?}");
    assert_eq!(reveal(&s, "db").await.unwrap(), (b"winner".to_vec(), 2));
    assert_eq!(*repo.records.lock().unwrap(), 1, "only version 1's record");
}

#[tokio::test]
async fn tool_secret_store_finishes_a_cancelled_put() {
    // contract: TLH-005 (a caller cancelled while its write is in the store does not release
    // the writer lock early: the write finishes, and the next put seals for the version after it)
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let gate = Mutex::new(Some((entered.clone(), release.clone())));
    let (_, s) = setup(MapRepo {
        gate,
        ..MapRepo::default()
    });
    let first = put(&s, "db", SecretKind::Opaque, b"one");
    tokio::select! {
        _ = first => panic!("the first put cannot finish before it is released"),
        () = entered.notified() => {}
    }
    // The caller's future is gone; its write is still in the store, holding the lock.
    release.notify_one();
    let second = put(&s, "db", SecretKind::Opaque, b"two").await.unwrap();
    assert_eq!(second.version, 2);
    assert_eq!(reveal(&s, "db").await.unwrap(), (b"two".to_vec(), 2));
}

// A request fingerprint binds the caller and the payload: the same caller and payload give the
// same print, under the KEK's id; another caller, name or value does not.
#[test]
fn tool_secret_fingerprint_binds_caller_and_payload() {
    let (_, s) = setup(MapRepo::default());
    let print = |by: &ActorRef, n: &str, v: &[u8]| {
        let value = SecretValue::new(v.to_vec());
        s.fingerprint(by, &project(1), &name(n), SecretKind::Opaque, &value)
            .unwrap()
    };
    let (one, other) = (ActorRef::break_glass(0), ActorRef::system());
    let (a, kek) = print(&one, "db", b"v");
    assert_eq!(print(&one, "db", b"v"), (a, kek.clone()));
    assert_eq!(kek, Kek::id(&FileKek::from_bytes(&[7; 32])));
    assert_ne!(print(&other, "db", b"v").0, a);
    assert_ne!(print(&one, "db2", b"v").0, a);
    assert_ne!(print(&one, "db", b"w").0, a);
}
