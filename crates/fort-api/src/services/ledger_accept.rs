//! `LedgerService.AcceptHeads` (SEC-007, SPA-474): an operator accepts the current ledger after a
//! suspected rollback. Admin socket only: the first statement refuses every other caller. Then,
//! each step only after the one before succeeded: the flag must be set; a signed
//! `ledger_heads_accepted` entry is committed and covered by a forced checkpoint of `system`;
//! only then are the saved heads replaced and the flag cleared, in one store transaction. A
//! failure before that leaves the flag and the saved heads as they were.

use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::ledger::payload::{EntryBody, KnownHead, LedgerHeadsAccepted};
use fort_core::ledger::{Actor, LedgerRecord, StreamRef};
use fort_core::{OrgId, TimestampMs};
use fort_ledger::startup::checkpoint_heads;
use fort_proto::v1::{AcceptHeadsRequest, AcceptHeadsResponse};
use fort_store::StoreError;
use tonic::Request;

use super::ledger::{LedgerApi, LedgerServiceApi};
use crate::authz::call_context;
use crate::error::ApiError;

/// The uid of a caller that came through the admin socket, `None` for every other way in. One
/// arm per `AuthVia`, no wildcard: a new way of authenticating does not compile until it is
/// decided here.
pub(crate) fn admin_socket_uid(c: &Caller) -> Option<u32> {
    match (&c.principal, &c.via) {
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => Some(*uid),
        // A browser session (the console) is not the admin socket either.
        (
            CallerPrincipal::BreakGlass,
            AuthVia::Oidc { .. } | AuthVia::LocalToken { .. } | AuthVia::LocalSession { .. },
        )
        | (
            CallerPrincipal::Principal { .. },
            AuthVia::Oidc { .. }
            | AuthVia::LocalToken { .. }
            | AuthVia::LocalSession { .. }
            | AuthVia::BreakGlass { .. },
        ) => None,
    }
}

fn not_suspected() -> ApiError {
    ApiError::Precondition {
        reason: "rollback_not_suspected",
        message: "no ledger rollback is flagged",
    }
}

/// The `ledger_heads_accepted` entry: who (the session's uid), since when the rollback was
/// suspected, the epoch and each stream's latest checkpoint head as they are now.
async fn accepted_record(
    api: &LedgerApi,
    uid: u32,
    suspected_since: TimestampMs,
    epoch: u32,
) -> Result<LedgerRecord, ApiError> {
    let heads: Vec<KnownHead> = checkpoint_heads(api.repo.as_ref())
        .await
        .map_err(|_| ApiError::LedgerUnavailable)?
        .into_iter()
        .map(|h| KnownHead {
            stream_id: h.stream_id,
            seq: h.head_seq,
            hash: h.head_hash,
        })
        .collect();
    let body = EntryBody::LedgerHeadsAccepted(LedgerHeadsAccepted {
        suspected_since,
        epoch,
        heads,
    });
    LedgerRecord::new(
        StreamRef::System,
        api.clock.now(),
        Actor::BreakGlass { uid },
        None,
        body,
        None,
    )
    .map_err(|_| ApiError::Internal)
}

pub(super) async fn accept(
    svc: &LedgerServiceApi,
    r: Request<AcceptHeadsRequest>,
) -> Result<AcceptHeadsResponse, ApiError> {
    // An unwired service answers UNAVAILABLE like its siblings (nothing is read for that);
    // then, before anything is read or written, only the admin socket.
    let api = svc.api()?;
    let caller = call_context(&r)?.caller.clone().ok_or(ApiError::Internal)?;
    let uid = admin_socket_uid(&caller).ok_or(ApiError::AdminSocketOnly)?;
    let Some(suspected_since) = api.heads.rollback_suspected().await? else {
        return Err(not_suspected());
    };
    let epoch = api.repo.meta().await.map_err(ApiError::from)?.epoch;
    let record = accepted_record(api, uid, suspected_since, epoch).await?;
    // Committed, then signed: a checkpoint of `system` must cover the entry before the flag goes.
    let entry = api
        .sink
        .record_durable(record, api.durable_timeout)
        .await
        .map_err(|_| ApiError::LedgerUnavailable)?;
    let cp = api
        .sink
        .force_checkpoint(&StreamRef::System.id(), api.durable_timeout)
        .await
        .map_err(|_| ApiError::LedgerUnavailable)?;
    if cp.head_seq < entry.seq {
        return Err(ApiError::LedgerUnavailable);
    }
    // The heads as they are after that checkpoint, which include the signed entry.
    let heads = checkpoint_heads(api.repo.as_ref())
        .await
        .map_err(|_| ApiError::LedgerUnavailable)?;
    match api
        .heads
        .accept_heads(&OrgId::default(), epoch, &heads, api.clock.now())
        .await
    {
        Ok(()) => {}
        // Another call cleared it first.
        Err(StoreError::Constraint("ledger_rollback_not_suspected")) => return Err(not_suspected()),
        Err(e) => return Err(ApiError::from(e)),
    }
    Ok(AcceptHeadsResponse {
        entry_seq: entry.seq.get(),
        epoch,
        streams: u32::try_from(heads.len()).unwrap_or(u32::MAX),
    })
}
