//! Reading `ToolService.PutToolSecret`'s client stream (design/10 §2.4, design/06 §2.6): the
//! header first and once, then chunks up to 64 KiB, held only in a zeroised buffer. The value
//! is never logged or echoed; what the `request_id` record keeps is a KEK-keyed MAC of it.

use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::runtime::OpId;
use fort_core::toolhost::{SecretKind, SecretName};
use fort_core::{ActorRef, ProjectId};
use fort_proto::v1::put_tool_secret_request::Part;
use fort_proto::v1::{PutToolSecretRequest, ToolSecretHeader};
use fort_toolhost::{SecretValue, ToolSecrets};
use tonic::Streaming;
use zeroize::Zeroizing;

use crate::authz::ScopeLookup;
use crate::convert::tool_secrets::kind_from;
use crate::error::ApiError;

/// The largest value (design/10 §2.3); `ToolSecrets::put` checks it again.
const MAX_VALUE: usize = 64 * 1024;

/// What the `request_id` record compares: a repeat must write exactly this again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PutTarget {
    pub project: ProjectId,
    pub name: SecretName,
    pub kind: SecretKind,
    /// `ToolSecrets::fingerprint`: a KEK-keyed MAC of caller, project, name, kind and value; never the
    /// value. It still compares after a restart (owner decision on #143).
    pub print: [u8; 32],
    /// The KEK the print was made with.
    pub key_id: String,
}

/// One read put.
pub(crate) struct Put {
    pub target: PutTarget,
    pub request_id: OpId,
    pub value: SecretValue,
}

/// The caller as a `*_by` actor (design/15 S8).
pub(crate) fn actor_of(c: &Caller) -> ActorRef {
    match (&c.principal, &c.via) {
        (CallerPrincipal::Principal { id, .. }, _) => ActorRef::principal(*id),
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => {
            ActorRef::break_glass(*uid)
        }
        (CallerPrincipal::BreakGlass, _) => ActorRef::break_glass(0),
    }
}

/// The next part; `None` only at the end of the stream. A message with no part is refused, never
/// taken for the end (frames after it would be dropped).
async fn next(s: &mut Streaming<PutToolSecretRequest>) -> Result<Option<Part>, ApiError> {
    let msg = s.message().await.map_err(|st| match st.code() {
        // A later frame above the size limit (`authz::body`, API-009) stays a size error.
        tonic::Code::ResourceExhausted | tonic::Code::OutOfRange => ApiError::TooLarge,
        _ => ApiError::invalid("chunk", "the stream ended with an error"),
    })?;
    match msg {
        None => Ok(None),
        Some(m) => m
            .part
            .map(Some)
            .ok_or_else(|| ApiError::invalid("part", "every message must be a header or a chunk")),
    }
}

async fn header(
    h: ToolSecretHeader,
    target: ProjectId,
    scopes: &dyn ScopeLookup,
) -> Result<(ProjectId, SecretName, SecretKind, OpId), ApiError> {
    let name = SecretName::new(&h.name)
        .map_err(|_| ApiError::invalid("header.name", "not a valid secret name"))?;
    let kind = kind_from(h.kind).ok_or_else(|| {
        ApiError::invalid(
            "header.kind",
            "must be TOOL_SECRET_KIND_OPAQUE or _REGISTRY",
        )
    })?;
    let request_id: OpId = h
        .request_id
        .parse()
        .map_err(|_| ApiError::invalid("header.request_id", "must be a UUID"))?;
    // The layer checked the scope on this same first frame; the handler binds to its answer.
    let project = scopes.project(&h.project).await?;
    if project != Some(target) {
        return Err(ApiError::Forbidden(Vec::new()));
    }
    Ok((target, name, kind, request_id))
}

/// The header (checked against `target`, the project the layer authorised), then the value.
pub(crate) async fn read(
    mut s: Streaming<PutToolSecretRequest>,
    target: ProjectId,
    scopes: &dyn ScopeLookup,
    secrets: &dyn ToolSecrets,
    by: &ActorRef,
) -> Result<Put, ApiError> {
    let Some(Part::Header(h)) = next(&mut s).await? else {
        return Err(ApiError::invalid("header", "must be the first message"));
    };
    let (project, name, kind, request_id) = header(h, target, scopes).await?;
    // The whole cap up front: the buffer never reallocates, so no copy is left unzeroised.
    let mut value = Zeroizing::new(Vec::with_capacity(MAX_VALUE));
    while let Some(part) = next(&mut s).await? {
        match part {
            Part::Header(_) => return Err(ApiError::invalid("header", "must be sent once")),
            // `c` is a view of tonic's receive buffer, not a copy: that buffer is the
            // transport's, which Fort cannot wipe (design/08, PRV-004).
            Part::Chunk(c) => {
                if value.len().saturating_add(c.len()) > MAX_VALUE {
                    return Err(ApiError::TooLarge);
                }
                value.extend_from_slice(&c);
            }
        }
    }
    if value.is_empty() {
        return Err(ApiError::invalid("chunk", "a value is required"));
    }
    let value = SecretValue::new(std::mem::take(&mut *value));
    let (print, key) = secrets
        .fingerprint(by, &project, &name, kind, &value)
        .map_err(|_| ApiError::StoreBusy)?;
    let key_id = key.0;
    let target = PutTarget {
        project,
        name,
        kind,
        print,
        key_id,
    };
    Ok(Put {
        target,
        request_id,
        value,
    })
}
