//! A put sealed for another version than the next one (a second writer got there first, or a
//! first put of a name sealed as if it existed) is `Conflict` and writes nothing: the winner's
//! row stays, and no ledger record or request row is added (TLH-005).

use fort_core::ActorRef;
use fort_core::ProjectId;
use fort_core::toolhost::{SecretKind, SecretName};

use super::super::fixtures::{Declared, T0, at, bundle, draft, op, tool_server, try_apply};
use super::super::{Ctx, Failure, Outcome, check_eq};
use super::{SecretStore, blob, server};
use crate::error::StoreError;
use crate::repos::ApiRequestRepo;
use crate::types::{RequestKey, SecretOwner};

const CASE: &str = "tool_secrets_put_with_a_stale_version_writes_nothing";

/// The case: the winner holds versions 1 and 2; the loser's update and a stale first put are
/// both refused, and nothing they carried is kept.
pub(super) async fn put_with_a_stale_version_writes_nothing<S: SecretStore>(s: &S) -> Outcome {
    // contract: TLH-005 (a value is stored only under the version it is sealed for)
    let (p, name) = winner(s).await?;
    let fresh = SecretName::new("other").ctx(CASE)?;
    let outbox = s.pending(500).await.ctx(CASE)?.len();
    let key = RequestKey {
        request_id: op(1, CASE)?,
        method: "fort.v1.ToolService/PutToolSecret",
        fingerprint: [9; 32],
        key_id: "k1".to_owned(),
    };
    let by = ActorRef::system();
    // The loser read version 1 and sealed for 2, with a request key.
    let sealed = blob(9, "k");
    let stale = s.put_sealed(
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
        "stale update",
        &stale.await,
        &Err(StoreError::Conflict),
    )?;
    // A first put sealed as if the name already held a version.
    let sealed = blob(8, "k");
    let first = s.put_sealed(
        &p,
        &fresh,
        SecretKind::Opaque,
        &sealed,
        2,
        &by,
        draft(CASE)?,
        None,
    );
    check_eq(
        CASE,
        "stale first put",
        &first.await,
        &Err(StoreError::Conflict),
    )?;
    untouched(s, &p, &name, &fresh, outbox, &key).await
}

/// A project with a tool server, and its secret written as versions 1 and 2, each sealed for
/// its own version.
async fn winner<S: SecretStore>(s: &S) -> Result<(ProjectId, SecretName), Failure> {
    let declared = Declared {
        tool_servers: vec![tool_server("proj", CASE)?],
        ..Declared::default()
    };
    try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?;
    let (p, by) = (server(s).await?.project_id, ActorRef::system());
    let name = SecretName::new("db-password").ctx(CASE)?;
    for (version, n) in [(1, 1), (2, 2)] {
        let sealed = blob(n, "k");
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
        check_eq(CASE, "winner", &put.await.ctx(CASE)?, &version)?;
    }
    Ok((p, name))
}

/// The winner's row is as it was, the stale first put added no row, and neither refused put
/// added a ledger record or a request row.
async fn untouched<S: SecretStore>(
    s: &S,
    p: &ProjectId,
    name: &SecretName,
    fresh: &SecretName,
    outbox: usize,
    key: &RequestKey,
) -> Outcome {
    let stored = s.get_sealed(p, name).await.ctx(CASE)?.ctx(CASE)?;
    let version = match &stored.owner {
        SecretOwner::Secret(meta) => meta.version,
        SecretOwner::RelayToken(_) => 0,
    };
    check_eq(
        CASE,
        "winner kept",
        &(version, stored.sealed),
        &(2, blob(2, "k")),
    )?;
    check_eq(
        CASE,
        "no new name",
        &s.get_sealed(p, fresh).await.ctx(CASE)?,
        &None,
    )?;
    check_eq(
        CASE,
        "no record",
        &s.pending(500).await.ctx(CASE)?.len(),
        &outbox,
    )?;
    let request = ApiRequestRepo::get(s, &key.request_id, at(T0))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "no request", &request.is_none(), &true)
}
