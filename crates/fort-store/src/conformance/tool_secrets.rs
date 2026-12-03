//! `ToolSecretRepo`: each put is a new version, and `reseal_all` re-seals every secret and relay
//! token or, when one fails, none.

use fort_core::toolhost::{SecretKind, SecretName};
use fort_core::{ActorRef, OrgId, ProjectId};

use super::fixtures::{Declared, T0, at, bundle, draft, tool_server, try_apply};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApiRequestRepo, BundleRepo, LedgerOutboxRepo, ToolSecretRepo, ToolServerRepo};
use crate::types::{
    Page, ResealError, SealedBlob, SecretOwner, StoredSecret, ToolServerQuery, ToolServerRecord,
};

#[path = "tool_secrets_stale.rs"]
mod stale;

/// What the suite needs: secrets, and the tool servers whose relay tokens it re-seals.
pub trait SecretStore:
    ToolSecretRepo + ToolServerRepo + BundleRepo + LedgerOutboxRepo + ApiRequestRepo
{
}
impl<T: ToolSecretRepo + ToolServerRepo + BundleRepo + LedgerOutboxRepo + ApiRequestRepo>
    SecretStore for T
{
}

/// Runs every `ToolSecretRepo` case on a fresh store.
pub async fn run<S: SecretStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    versions_and_reseal(&fresh().await).await?;
    delete_refused_while_used(&fresh().await).await?;
    delete_refused_on_unreadable_spec(&fresh().await).await?;
    put_records_its_request(&fresh().await).await?;
    stale::put_with_a_stale_version_writes_nothing(&fresh().await).await
}

fn blob(n: u8, kek: &str) -> SealedBlob {
    SealedBlob {
        nonce: vec![n; 12],
        ciphertext: vec![n; 32],
        kek_id: kek.to_owned(),
    }
}

async fn server<S: SecretStore>(s: &S) -> Result<ToolServerRecord, Failure> {
    let q = ToolServerQuery {
        org: OrgId::default(),
        project: None,
        include_deleted: false,
        page: Page::default(),
    };
    ToolServerRepo::list(s, q)
        .await
        .ctx(CASE)?
        .items
        .into_iter()
        .next()
        .ctx(CASE)
}

const CASE: &str = "tool_secrets_versions_and_reseal";

async fn versions_and_reseal<S: SecretStore>(s: &S) -> Outcome {
    let declared = Declared {
        tool_servers: vec![tool_server("proj", CASE)?],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let ts = server(s).await?;
    let (p, name) = (ts.project_id, SecretName::new("db-password").ctx(CASE)?);
    let by = ActorRef::system();
    for (version, n) in [(1, 1), (2, 2)] {
        let sealed = blob(n, "kek1");
        let put = s.put_sealed(
            &p,
            &name,
            SecretKind::Opaque,
            &sealed,
            version,
            &by,
            draft(CASE)?,
            None,
        );
        check_eq(CASE, "version", &put.await.ctx(CASE)?, &version)?;
    }
    let stored = s.get_sealed(&p, &name).await.ctx(CASE)?.ctx(CASE)?;
    let version = match &stored.owner {
        SecretOwner::Secret(meta) => meta.version,
        SecretOwner::RelayToken(_) => 0,
    };
    check_eq(
        CASE,
        "stored",
        &(version, stored.sealed),
        &(2, blob(2, "kek1")),
    )?;
    let versions: Vec<_> = s
        .list_meta(&p)
        .await
        .ctx(CASE)?
        .iter()
        .map(|m| m.version)
        .collect();
    check_eq(CASE, "listed versions", &versions, &vec![2])?;
    s.set_relay_token(&ts.id, &blob(3, "kek1"), at(T0))
        .await
        .ctx(CASE)?;
    reseal(s, &p, &name).await?;
    ToolSecretRepo::delete(s, &p, &name, &ActorRef::system(), draft(CASE)?)
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "after delete",
        &s.get_sealed(&p, &name).await.ctx(CASE)?,
        &None,
    )?;
    let again = ToolSecretRepo::delete(s, &p, &name, &ActorRef::system(), draft(CASE)?).await;
    check_eq(CASE, "delete again", &again, &Err(StoreError::NotFound))
}

/// A failing callback re-seals nothing; a good one re-seals the secret and the relay token.
async fn reseal<S: SecretStore>(s: &S, p: &ProjectId, name: &SecretName) -> Outcome {
    let refuse_relay = |v: &StoredSecret| match v.owner {
        SecretOwner::RelayToken(_) => Err(ResealError),
        SecretOwner::Secret(_) => Ok(blob(4, "kek2")),
    };
    check_eq(
        CASE,
        "failed reseal",
        &s.reseal_all(&refuse_relay).await,
        &Err(StoreError::Corrupt),
    )?;
    let kept = s.get_sealed(p, name).await.ctx(CASE)?.map(|v| v.sealed);
    check_eq(
        CASE,
        "secret after a failed reseal",
        &kept,
        &Some(blob(2, "kek1")),
    )?;
    let rekey = |_: &StoredSecret| -> Result<SealedBlob, ResealError> { Ok(blob(5, "kek2")) };
    check_eq(CASE, "resealed", &s.reseal_all(&rekey).await.ctx(CASE)?, &2)?;
    let kek = s
        .get_sealed(p, name)
        .await
        .ctx(CASE)?
        .map(|v| v.sealed.kek_id);
    let relay = server(s).await?.relay_token.map(|b| b.kek_id);
    let want = (Some("kek2".to_owned()), Some("kek2".to_owned()));
    check_eq(CASE, "keks after reseal", &(kek, relay), &want)
}

/// A tool server the bundle still wants, in the same project, that names the secret (as a
/// credential or `registry_auth`) refuses its delete, in the delete's own transaction (owner
/// decision on #143); once the bundle drops it, the delete goes through.
#[allow(
    clippy::too_many_lines,
    reason = "each refusal, then the bundle dropping the server"
)]
async fn delete_refused_while_used<S: SecretStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_secrets_delete_refused_while_used";
    let mut uses = tool_server("proj", CASE)?;
    uses.spec_json =
        r#"{"credentials":[{"secret":"db-password","env":"DB"}],"registry_auth":"reg"}"#.into();
    let declared = Declared {
        tool_servers: vec![uses.clone()],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let p = server(s).await?.project_id;
    let by = ActorRef::system();
    for (n, name) in ["db-password", "reg", "free"].into_iter().enumerate() {
        let name = SecretName::new(name).ctx(CASE)?;
        let n = u8::try_from(n).ctx(CASE)?;
        let sealed = blob(n, "k");
        let put = s.put_sealed(
            &p,
            &name,
            SecretKind::Opaque,
            &sealed,
            1,
            &by,
            draft(CASE)?,
            None,
        );
        put.await.ctx(CASE)?;
    }
    for name in ["db-password", "reg"] {
        let name = SecretName::new(name).ctx(CASE)?;
        let refused = ToolSecretRepo::delete(s, &p, &name, &by, draft(CASE)?).await;
        check_eq(
            CASE,
            "in use",
            &refused,
            &Err(StoreError::Constraint("tool_secret_in_use")),
        )?;
        check_eq(
            CASE,
            "kept",
            &s.get_sealed(&p, &name).await.ctx(CASE)?.is_some(),
            &true,
        )?;
    }
    let free = SecretName::new("free").ctx(CASE)?;
    ToolSecretRepo::delete(s, &p, &free, &by, draft(CASE)?)
        .await
        .ctx(CASE)?;
    uses.desired = crate::types::Desired::Absent;
    let dropped = Declared {
        tool_servers: vec![uses],
        ..Declared::default()
    };
    let active = Some(fort_core::BundleHash::from_bytes([1; 32]));
    try_apply(s, 2, bundle(2, CASE)?, active, dropped, CASE)
        .await?
        .ctx(CASE)?;
    let name = SecretName::new("db-password").ctx(CASE)?;
    ToolSecretRepo::delete(s, &p, &name, &by, draft(CASE)?)
        .await
        .ctx(CASE)
}

/// A live tool server whose spec does not parse may name the secret: the delete is refused as
/// `Corrupt` and keeps it, never counted as unused.
async fn delete_refused_on_unreadable_spec<S: SecretStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_secrets_delete_refused_on_unreadable_spec";
    let mut unreadable = tool_server("proj", CASE)?;
    unreadable.spec_json = "{not json".into();
    let declared = Declared {
        tool_servers: vec![unreadable],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let (p, by) = (server(s).await?.project_id, ActorRef::system());
    let name = SecretName::new("db-password").ctx(CASE)?;
    let sealed = blob(1, "k");
    let put = s.put_sealed(
        &p,
        &name,
        SecretKind::Opaque,
        &sealed,
        1,
        &by,
        draft(CASE)?,
        None,
    );
    put.await.ctx(CASE)?;
    let refused = ToolSecretRepo::delete(s, &p, &name, &by, draft(CASE)?).await;
    check_eq(CASE, "refused", &refused, &Err(StoreError::Corrupt))?;
    check_eq(
        CASE,
        "kept",
        &s.get_sealed(&p, &name).await.ctx(CASE)?.is_some(),
        &true,
    )
}

/// A put with a request key records it in the same write, with the resulting metadata as its
/// result; a second record of that id is refused and writes nothing; records expire by time.
#[allow(
    clippy::too_many_lines,
    reason = "the record, its refusal, expiry and purge in order"
)]
async fn put_records_its_request<S: SecretStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_secrets_put_records_its_request";
    let declared = Declared {
        tool_servers: vec![tool_server("proj", CASE)?],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let p = server(s).await?.project_id;
    let (name, by) = (
        SecretName::new("db-password").ctx(CASE)?,
        ActorRef::system(),
    );
    let key = crate::types::RequestKey {
        request_id: super::fixtures::op(1, CASE)?,
        method: "fort.v1.ToolService/PutToolSecret",
        fingerprint: [9; 32],
        key_id: "k1".to_owned(),
    };
    let sealed = blob(1, "k");
    let put = s.put_sealed(
        &p,
        &name,
        SecretKind::Opaque,
        &sealed,
        1,
        &by,
        draft(CASE)?,
        Some(&key),
    );
    check_eq(CASE, "version", &put.await.ctx(CASE)?, &1)?;
    let row = ApiRequestRepo::get(s, &key.request_id, at(T0))
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    check_eq(CASE, "method", &row.method.as_str(), &key.method)?;
    check_eq(
        CASE,
        "fingerprint",
        &(row.fingerprint, row.key_id.as_str()),
        &(key.fingerprint, "k1"),
    )?;
    let meta: fort_core::toolhost::SecretMeta = serde_json::from_str(&row.result_json).ctx(CASE)?;
    check_eq(
        CASE,
        "recorded version",
        &(meta.version, meta.name.clone()),
        &(1, name.clone()),
    )?;
    let again = s.put_sealed(
        &p,
        &name,
        SecretKind::Opaque,
        &sealed,
        2,
        &by,
        draft(CASE)?,
        Some(&key),
    );
    check_eq(
        CASE,
        "second record",
        &again.await,
        &Err(StoreError::Constraint("api_requests")),
    )?;
    let meta = s.get_sealed(&p, &name).await.ctx(CASE)?.ctx(CASE)?;
    let version = match meta.owner {
        SecretOwner::Secret(m) => m.version,
        SecretOwner::RelayToken(_) => 0,
    };
    check_eq(CASE, "nothing written by the refused one", &version, &1)?;
    let later = ApiRequestRepo::get(s, &key.request_id, at(T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "older than since", &later.is_none(), &true)?;
    check_eq(
        CASE,
        "purged",
        &s.purge_before(at(T0 + 1), 10).await.ctx(CASE)?,
        &1,
    )?;
    let gone = ApiRequestRepo::get(s, &key.request_id, at(0))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "gone", &gone.is_none(), &true)
}
