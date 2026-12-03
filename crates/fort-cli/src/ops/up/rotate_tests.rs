#![allow(clippy::unwrap_used, clippy::unimplemented)]

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use fort_core::ledger::ToolsRecord;
use fort_core::toolhost::{SecretKind, SecretMeta, SecretName, ToolServerId};
use fort_core::{ActorRef, ProjectId};
use fort_store::StoreError;
use fort_store::types::SecretOwner;
use fort_toolhost::FileKek;
use tonic::async_trait;

use super::*;
use crate::ops::keys::Ids;

/// Sealed rows, all or nothing on `reseal_all` like the real store.
struct Rows(Mutex<Vec<StoredSecret>>);

#[async_trait]
#[allow(clippy::too_many_arguments, reason = "the trait's signature")]
impl ToolSecretRepo for Rows {
    async fn put_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
        kind: SecretKind,
        sealed: &SealedBlob,
        version: u32,
        by: &ActorRef,
        _: ToolsRecord,
        _: Option<&fort_store::types::RequestKey>,
    ) -> Result<u32, StoreError> {
        // As the real store (TLH-005): the next version (the stored one `+ 1`, or 1) must be
        // the one `sealed` is sealed for, checked before any write; a mismatch changes nothing.
        let mut rows = self.0.lock().unwrap();
        let named = |r: &StoredSecret| matches!(&r.owner, SecretOwner::Secret(m) if m.project == *p && m.name == *n);
        let next = match rows.iter().find(|r| named(r)).map(|r| &r.owner) {
            Some(SecretOwner::Secret(m)) => m.version.checked_add(1),
            Some(SecretOwner::RelayToken(_)) => None,
            None => Some(1),
        };
        if next != Some(version) {
            return Err(StoreError::Conflict);
        }
        let meta = SecretMeta {
            project: *p,
            name: n.clone(),
            kind,
            version,
            created_by: by.clone(),
            updated_by: by.clone(),
            created_at: TimestampMs::from_millis(0),
            updated_at: TimestampMs::from_millis(0),
        };
        let row = StoredSecret {
            owner: SecretOwner::Secret(meta),
            sealed: sealed.clone(),
        };
        rows.retain(|r| !named(r));
        rows.push(row);
        Ok(version)
    }
    async fn get_sealed(
        &self,
        p: &ProjectId,
        n: &SecretName,
    ) -> Result<Option<StoredSecret>, StoreError> {
        let rows = self.0.lock().unwrap();
        let hit = |r: &&StoredSecret| matches!(&r.owner, SecretOwner::Secret(m) if m.project == *p && m.name == *n);
        Ok(rows.iter().find(hit).cloned())
    }
    async fn list_meta(&self, _: &ProjectId) -> Result<Vec<SecretMeta>, StoreError> {
        let rows = self.0.lock().unwrap();
        let meta = |r: &StoredSecret| match &r.owner {
            SecretOwner::Secret(m) => Some(m.clone()),
            SecretOwner::RelayToken(_) => None,
        };
        Ok(rows.iter().filter_map(meta).collect())
    }
    async fn delete(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: &ActorRef,
        _: ToolsRecord,
    ) -> Result<(), StoreError> {
        unimplemented!()
    }
    async fn reseal_all(
        &self,
        f: &(dyn for<'a> Fn(&'a StoredSecret) -> Result<SealedBlob, ResealError> + Sync),
    ) -> Result<u64, StoreError> {
        let mut rows = self.0.lock().unwrap();
        let new: Result<Vec<_>, _> = rows.iter().map(f).collect();
        let new = new.map_err(|_| StoreError::Corrupt)?;
        for (r, s) in rows.iter_mut().zip(new) {
            r.sealed = s;
        }
        Ok(rows.len() as u64)
    }
}

fn row(n: u8, kek_id: &str) -> StoredSecret {
    let id = ToolServerId::parse_upper(&format!("01HAAAAAAAAAAAAAAAAAAAAA{n:02}")).unwrap();
    StoredSecret {
        owner: SecretOwner::RelayToken(id),
        sealed: SealedBlob {
            nonce: vec![n; 12],
            ciphertext: vec![n; 32],
            kek_id: kek_id.to_owned(),
        },
    }
}

/// A root with the current KEK; returns it with the ids and the KEK's id.
fn root(name: &str) -> (Layout, HostIds, String) {
    let dir = std::env::temp_dir().join(format!("fkek{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("var/lib/fort/keys")).unwrap();
    let m = fs::metadata(&dir).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let ids = HostIds {
        root: me,
        fort: me,
        openshell: me,
        fort_icp_gid: me.gid,
    };
    let layout = Layout::new(dir);
    let key = [7u8; 32];
    fs::write(layout.path(TOOLSECRETS_KEK), key).unwrap();
    (layout, ids, crate::ops::rotate::kek_id(&key))
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

const NOW: TimestampMs = TimestampMs::from_millis(42);

#[test]
fn kek_mixed_ids_refused() {
    let (layout, ids, current) = root("mixed");
    let next = [9u8; 32];
    fs::write(layout.path(TOOLSECRETS_KEK_NEXT), next).unwrap();
    let staged = crate::ops::rotate::kek_id(&next);
    let rows = Rows(Mutex::new(vec![row(1, &current), row(2, &staged)]));
    let before = rows.0.lock().unwrap().clone();
    let rt = rt();
    let e = kek_flow(&layout, rt.handle(), &ids, NOW, false, Some(&rows)).unwrap_err();
    assert!(e.to_string().contains("mixed or unknown"), "{e}");
    assert_eq!(*rows.0.lock().unwrap(), before);
    assert_eq!(fs::read(layout.path(TOOLSECRETS_KEK)).unwrap(), [7u8; 32]);
    assert_eq!(fs::read(layout.path(TOOLSECRETS_KEK_NEXT)).unwrap(), next);

    // An unknown id before staging: no `.next` is written.
    let (layout, ids, _) = root("unknown");
    let rows = Rows(Mutex::new(vec![row(1, "0000000000000000")]));
    assert!(kek_flow(&layout, rt.handle(), &ids, NOW, true, Some(&rows)).is_err());
    assert!(!layout.path(TOOLSECRETS_KEK_NEXT).exists());
}

#[test]
fn kek_rotation_empty_store() {
    let (layout, ids, _) = root("empty");
    let rt = rt();
    let r = kek_flow(&layout, rt.handle(), &ids, NOW, true, None).unwrap();
    assert_eq!(r.change, Change::Update { diff: None });
    assert!(!layout.path(TOOLSECRETS_KEK_NEXT).exists());
    assert_ne!(fs::read(layout.path(TOOLSECRETS_KEK)).unwrap(), [7u8; 32]);
}

#[test]
fn kek_resumes_after_reseal() {
    // A crash after the re-seal, before the promote: every row already uses the staged KEK.
    let (layout, ids, _) = root("resume");
    let next = [9u8; 32];
    fs::write(layout.path(TOOLSECRETS_KEK_NEXT), next).unwrap();
    let staged = crate::ops::rotate::kek_id(&next);
    let rows = Rows(Mutex::new(vec![row(1, &staged)]));
    let rt = rt();
    kek_flow(&layout, rt.handle(), &ids, NOW, false, Some(&rows)).unwrap();
    assert_eq!(fs::read(layout.path(TOOLSECRETS_KEK)).unwrap(), next);
    assert!(!layout.path(TOOLSECRETS_KEK_NEXT).exists());

    // Rows the staged KEK cannot have sealed fail the re-seal; nothing is promoted.
    let (layout, ids, current) = root("bad");
    fs::write(layout.path(TOOLSECRETS_KEK_NEXT), next).unwrap();
    let rows = Rows(Mutex::new(vec![row(1, &current)]));
    let before = rows.0.lock().unwrap().clone();
    assert!(kek_flow(&layout, rt.handle(), &ids, NOW, false, Some(&rows)).is_err());
    assert_eq!(*rows.0.lock().unwrap(), before);
    assert_eq!(fs::read(layout.path(TOOLSECRETS_KEK)).unwrap(), [7u8; 32]);
}

#[test]
fn rows_fake_refuses_a_stale_version() {
    // As the real store (TLH-005): a put sealed for another version than the next changes no
    // rows, so the rotation tests' fake cannot keep a value under a version it was not sealed for.
    let store = Rows(Mutex::new(vec![]));
    let p = ProjectId::parse_upper("01HBBBBBBBBBBBBBBBBBBBBBBB").unwrap();
    let (db, other) = (
        SecretName::new("db").unwrap(),
        SecretName::new("other").unwrap(),
    );
    let blob = |n: u8| SealedBlob {
        nonce: vec![n; 12],
        ciphertext: vec![n; 32],
        kek_id: "k".to_owned(),
    };
    let rt = rt();
    let put = |n: &SecretName, b: SealedBlob, v: u32| {
        let rec = draft().unwrap();
        let by = ActorRef::system();
        rt.block_on(store.put_sealed(&p, n, SecretKind::Opaque, &b, v, &by, rec, None))
    };
    assert_eq!(put(&db, blob(1), 1), Ok(1));
    assert_eq!(
        put(&db, blob(2), 1),
        Err(StoreError::Conflict),
        "stale update"
    );
    assert_eq!(
        put(&other, blob(3), 2),
        Err(StoreError::Conflict),
        "stale first put"
    );
    let rows = store.0.lock().unwrap();
    let first = |r: &StoredSecret| {
        matches!(&r.owner, SecretOwner::Secret(m) if m.name == db && m.version == 1)
            && r.sealed == blob(1)
    };
    assert!(
        matches!(rows.as_slice(), [r] if first(r)),
        "only the first put's row"
    );
}

/// Records for `SealedSecrets` (the ledger is not under test here).
struct NoRecords;

fn draft() -> Result<ToolsRecord, fort_toolhost::SecretError> {
    use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
    use fort_core::ledger::{Actor, LedgerDraft, StreamId};
    let stream = StreamId::new("system").map_err(|_| fort_toolhost::SecretError::Store)?;
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(
        stream,
        TimestampMs::from_millis(1),
        Actor::System {},
        None,
        body,
    )
    .map_err(|_| fort_toolhost::SecretError::Store)
}

impl fort_toolhost::secrets::SecretRecords for NoRecords {
    fn set(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: u32,
        _: &ActorRef,
    ) -> Result<ToolsRecord, fort_toolhost::SecretError> {
        draft()
    }
    fn deleted(
        &self,
        _: &ProjectId,
        _: &SecretName,
        _: &ActorRef,
    ) -> Result<ToolsRecord, fort_toolhost::SecretError> {
        draft()
    }
}

#[test]
fn kek_rotation_reseals_real_rows() {
    use fort_toolhost::secrets::SealedSecrets;
    use fort_toolhost::{SecretValue, ToolSecrets as _};
    let (layout, ids, current) = root("real");
    let store = std::sync::Arc::new(Rows(Mutex::new(vec![])));
    let old = std::sync::Arc::new(FileKek::from_test_bytes(&[7u8; 32]));
    let secrets = SealedSecrets::new(store.clone(), old, std::sync::Arc::new(NoRecords));
    let (project, name) = (
        ProjectId::parse_upper("01HBBBBBBBBBBBBBBBBBBBBBBB").unwrap(),
        SecretName::new("github-token").unwrap(),
    );
    let rt = rt();
    let value = SecretValue::new(b"s3cret".to_vec());
    rt.block_on(secrets.put(
        &project,
        &name,
        SecretKind::Opaque,
        value,
        &ActorRef::system(),
    ))
    .unwrap();
    let r = kek_flow(&layout, rt.handle(), &ids, NOW, true, Some(&*store)).unwrap();
    assert_eq!(r.change, Change::Update { diff: None });
    let row = rt
        .block_on(store.get_sealed(&project, &name))
        .unwrap()
        .unwrap();
    assert_ne!(row.sealed.kek_id, current);
    assert!(!layout.path(TOOLSECRETS_KEK_NEXT).exists());
    // The row opens under the promoted key with its own AAD: a fresh rotation with that key as
    // both its keys re-seals it, which opens it under the current one first.
    let check = std::env::temp_dir().join(format!("fkek{}-promoted", std::process::id()));
    let _ = fs::remove_dir_all(&check);
    fs::create_dir_all(&check).unwrap();
    let promoted = fs::read(layout.path(TOOLSECRETS_KEK)).unwrap();
    for file in ["toolsecrets.kek", "toolsecrets.kek.next"] {
        fs::write(check.join(file), &promoted).unwrap();
    }
    let both = KekRotation::load(&check.join("toolsecrets.kek")).unwrap();
    assert!(reseal_stored(&both, &row).is_ok());
    fs::remove_dir_all(&check).unwrap();
}
