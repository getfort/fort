//! `LedgerService`: entries, streams, checkpoints and online `VerifyRange` over `ledger.db`
//! (design/04 §2.9, §3.11, §3.12; M06g); `ExportLedger` is in `ledger_export`. Without explicit
//! streams a call covers only the streams the caller may read, filtered before paging
//! (API-004); an explicit stream it may not read is `PERMISSION_DENIED`, never dropped. Errors
//! and logs carry stream ids, seqs and counts only, never entry content (SEC-002).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use fort_core::Clock;
use fort_core::identity::{Permission, ProjectSet};
use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{DurableSink, Hash32, SealedEntry, Seq, StreamId, StreamRef};
use fort_core::{AgentId, ProjectId, ReasonCode};
use fort_ledger::keys::LedgerKey;
use fort_ledger::query::{Cursor, LedgerQuery, QueryError, QueryFilter, SizeBudget, StreamRow};
use fort_proto::v1::ledger_service_server::LedgerService;
use fort_proto::v1::{
    AcceptHeadsRequest, AcceptHeadsResponse, ExportLedgerRequest, ExportLedgerResponse,
    GetCheckpointRequest, GetCheckpointResponse, ListStreamsRequest, ListStreamsResponse,
    MissingPermission, Order, QueryLedgerRequest, QueryLedgerResponse, VerifyRangeRequest,
    VerifyRangeResponse,
};
use fort_store::repos::LedgerRepo;
use fort_store::types::StreamSummary;
use prost::Message as _;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use crate::RESPONSE_LIMIT;
use crate::authz::{ResolvedScope, ScopeLookup, call_context, decode::fingerprint};
use crate::convert::common::parse_id;
use crate::convert::ledger as convert;
use crate::error::{ApiError, too_many_findings};
use crate::pagination::{MAX_PAGE, PageCursor, page_size_u32};

const QUERY: &str = "/fort.v1.LedgerService/QueryLedger";
const LIST: &str = "/fort.v1.LedgerService/ListStreams";
/// What a `QueryLedger` page keeps free for its token and field overhead.
const TOKEN_ROOM: usize = 64 * 1024;
/// What a `QueryLedger` page's entries may take.
const ENTRY_BUDGET: usize = RESPONSE_LIMIT - TOKEN_ROOM;

/// What `LedgerService` runs against; fortd's `wiring::api` (M08i) builds it.
#[derive(Clone)]
pub struct LedgerApi {
    /// `ledger.db`.
    pub repo: Arc<dyn LedgerRepo>,
    /// The writer: an export's forced checkpoints and its `ledger_exported`.
    pub sink: Arc<dyn DurableSink>,
    /// `state.db`'s saved checkpoint heads and rollback flag, which `AcceptHeads` clears.
    pub heads: Arc<dyn fort_store::repos::CheckpointHeadRepo>,
    /// Signs export manifests.
    pub key: Arc<LedgerKey>,
    /// `manifest.created_at`.
    pub clock: Arc<dyn Clock>,
    /// `[ledger]`'s durable write timeout, for each forced checkpoint and the export's end.
    pub durable_timeout: Duration,
    /// The highest applied `ledger.db` migration (`manifest.ledger_schema_version`).
    pub ledger_schema_version: u32,
}

impl std::fmt::Debug for LedgerApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LedgerApi")
            .field("durable_timeout", &self.durable_timeout)
            .field("ledger_schema_version", &self.ledger_schema_version)
            .finish_non_exhaustive()
    }
}

/// The `LedgerService` handlers.
#[derive(Clone, Default)]
pub struct LedgerServiceApi {
    ledger: Option<LedgerApi>,
    scopes: Option<Arc<dyn ScopeLookup>>,
}

impl std::fmt::Debug for LedgerServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LedgerServiceApi")
            .field("ledger", &self.ledger)
            .finish_non_exhaustive()
    }
}

/// How a call may see one stream.
enum Access {
    /// Readable and inside `project_id` (or no filter).
    Listed,
    /// Readable, but not a stream of `project_id`.
    OutsideProject,
    /// Not readable.
    Forbidden,
}

/// The streams a call may see: the caller's projects for the RPC's permission (`system` and
/// `gateway` need all of them, a global grant), narrowed to `project_id`'s `agent:` and
/// `tools:` streams when the request names one.
pub(super) struct Visible<'a> {
    scopes: &'a dyn ScopeLookup,
    set: &'a ProjectSet,
    project: Option<ProjectId>,
    perm: Permission,
}

impl<'a> Visible<'a> {
    /// The layer checked only that the caller may use `project_id`; the name is resolved here
    /// again (it may name another project since), and must be one of the caller's.
    pub(super) async fn new(
        scopes: &'a dyn ScopeLookup,
        set: &'a ProjectSet,
        project_id: &str,
        perm: Permission,
    ) -> Result<Self, ApiError> {
        let project = match project_id {
            "" => None,
            p => {
                let p = scopes.project(p).await?.ok_or(ApiError::NotFound)?;
                if !set.contains(&p) {
                    return Err(ApiError::Forbidden(Vec::new()));
                }
                Some(p)
            }
        };
        Ok(Self {
            scopes,
            set,
            project,
            perm,
        })
    }

    async fn access(&self, s: &StreamId) -> Result<Access, ApiError> {
        // A lookup error fails the call (ENF-011); an unknown object is nobody's but a global
        // holder's.
        let owner = match StreamRef::from(s) {
            StreamRef::System | StreamRef::Gateway => None,
            StreamRef::Agent(a) => self.scopes.agent(a).await?,
            StreamRef::Tools(t) => self.scopes.tool_server(t).await?,
        };
        let readable = match (owner, self.set) {
            (_, ProjectSet::All) => true,
            (Some(p), set) => set.contains(&p),
            (None, _) => false,
        };
        Ok(match self.project {
            _ if !readable => Access::Forbidden,
            Some(f) if owner != Some(f) => Access::OutsideProject,
            _ => Access::Listed,
        })
    }

    /// Explicit streams: each must be readable (else `PERMISSION_DENIED` naming it) and inside
    /// `project_id` (else `INVALID_ARGUMENT`).
    pub(super) async fn check(&self, streams: &[StreamId]) -> Result<(), ApiError> {
        for s in streams {
            match self.access(s).await? {
                Access::Listed => {}
                Access::OutsideProject => {
                    return Err(ApiError::invalid(
                        "stream_ids",
                        "must be streams of project_id",
                    ));
                }
                Access::Forbidden => {
                    let global =
                        matches!(StreamRef::from(s), StreamRef::System | StreamRef::Gateway);
                    return Err(ApiError::Forbidden(vec![MissingPermission {
                        permission: self.perm.as_str().to_owned(),
                        scope: if global {
                            "global".to_owned()
                        } else {
                            String::new()
                        },
                        object: format!("stream {s}"),
                    }]));
                }
            }
        }
        Ok(())
    }

    /// The streams of `all` this call lists.
    pub(super) async fn filter(
        &self,
        all: Vec<StreamSummary>,
    ) -> Result<Vec<StreamSummary>, ApiError> {
        let mut out = Vec::with_capacity(all.len());
        for s in all {
            if matches!(self.access(&s.stream_id).await?, Access::Listed) {
                out.push(s);
            }
        }
        Ok(out)
    }
}

/// The caller's projects for a LIST-scoped call.
pub(super) fn list_scope<T>(r: &Request<T>) -> Result<&ProjectSet, ApiError> {
    match &call_context(r)?.scope {
        ResolvedScope::List(set) => Ok(set),
        _ => Err(ApiError::Internal),
    }
}

const STREAM_FORM: &str = "must be system, gateway, agent:<id> or tools:<id>";

/// A single-stream RPC's `stream_id`.
fn stream_id(raw: &str) -> Result<StreamId, ApiError> {
    StreamId::new(raw).map_err(|_| ApiError::invalid("stream_id", STREAM_FORM))
}

/// Stream ids from a request, sorted and deduplicated; one that does not parse is
/// `INVALID_ARGUMENT`.
pub(super) fn stream_ids(field: &str, raw: &[String]) -> Result<Vec<StreamId>, ApiError> {
    let parse =
        |s: &String| StreamId::new(s.as_str()).map_err(|_| ApiError::invalid(field, STREAM_FORM));
    let mut out = raw.iter().map(parse).collect::<Result<Vec<_>, _>>()?;
    out.sort();
    out.dedup();
    Ok(out)
}

fn invalid(
    field: &'static str,
    description: &str,
) -> impl FnOnce(fort_core::InvalidValue) -> ApiError {
    move |_| ApiError::invalid(field, description)
}

/// `QueryLedger`'s filters, checked; `agent_id` becomes its stream.
fn filter(req: &QueryLedgerRequest) -> Result<QueryFilter, ApiError> {
    let mut streams = stream_ids("stream_ids", &req.stream_ids)?;
    if !req.agent_id.is_empty() {
        if !streams.is_empty() {
            return Err(ApiError::invalid(
                "agent_id",
                "must not be set with stream_ids",
            ));
        }
        let a: AgentId = parse_id("agent_id", &req.agent_id)?;
        streams.push(StreamRef::Agent(a).id());
    }
    let one_stream = streams.iter().collect::<BTreeSet<_>>().len() == 1;
    let from_seq = match req.from_seq {
        0 => None,
        _ if !one_stream => {
            return Err(ApiError::invalid("from_seq", "needs exactly one stream"));
        }
        n => Some(Seq::new(n).map_err(invalid("from_seq", "is out of range"))?),
    };
    let kinds = req.kinds.iter().map(|k| k.parse::<EntryKind>());
    let kinds = kinds
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid("kinds", "must be entry kind names"))?;
    let (from, to) = (
        convert::ms("from_ts", req.from_ts.as_ref())?,
        convert::ms("to_ts", req.to_ts.as_ref())?,
    );
    if let (Some(a), Some(b)) = (from, to)
        && a >= b
    {
        return Err(ApiError::invalid("to_ts", "must be after from_ts"));
    }
    let descending = match Order::try_from(req.order) {
        Ok(Order::Unspecified | Order::Asc) => false,
        Ok(Order::Desc) => true,
        Err(_) => return Err(ApiError::invalid("order", "must be ASC or DESC")),
    };
    let text = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    Ok(QueryFilter {
        streams,
        one_stream,
        kinds,
        from,
        to,
        from_seq,
        reason_code: text(&req.reason_code)
            .map(ReasonCode::new)
            .transpose()
            .map_err(invalid("reason_code", "must be a reason code"))?,
        approval_id: text(&req.approval_id)
            .map(|a| parse_id("approval_id", &a))
            .transpose()?,
        call_hash: text(&req.call_hash)
            .map(|h| h.parse::<Hash32>())
            .transpose()
            .map_err(invalid("call_hash", "must be 64 lowercase hex characters"))?,
        ocsf_class_uid: (req.ocsf_class_uid != 0).then_some(req.ocsf_class_uid),
        provider: text(&req.provider),
        descending,
    })
}

/// A field of `m`'s encoded length in its message: tag, length and bytes.
fn field_len(m: &impl prost::Message) -> usize {
    let n = m.encoded_len();
    1 + prost::encoding::encoded_len_varint(u64::try_from(n).unwrap_or(u64::MAX)) + n
}

impl LedgerServiceApi {
    /// The handlers over `ledger` (`None`: every RPC answers `LEDGER_UNAVAILABLE`).
    pub(crate) fn new(ledger: Option<LedgerApi>, scopes: Arc<dyn ScopeLookup>) -> Self {
        Self {
            ledger,
            scopes: Some(scopes),
        }
    }

    pub(super) fn api(&self) -> Result<&LedgerApi, ApiError> {
        self.ledger.as_ref().ok_or(ApiError::LedgerUnavailable)
    }

    pub(super) fn scopes(&self) -> Result<&dyn ScopeLookup, ApiError> {
        self.scopes.as_deref().ok_or(ApiError::Internal)
    }

    /// The streams a call covers: its explicit ones, checked, each of which must exist; or
    /// every stream it may see.
    pub(super) async fn selected(
        &self,
        vis: &Visible<'_>,
        explicit: Vec<StreamId>,
    ) -> Result<Vec<StreamId>, ApiError> {
        let all = self.api()?.repo.streams().await?;
        if explicit.is_empty() {
            let seen = vis.filter(all).await?;
            return Ok(seen.into_iter().map(|s| s.stream_id).collect());
        }
        vis.check(&explicit).await?;
        if let Some(missing) = explicit
            .iter()
            .find(|s| !all.iter().any(|x| &x.stream_id == *s))
        {
            tracing::debug!(stream = %missing, "ledger stream has no entries");
            return Err(ApiError::NotFound);
        }
        Ok(explicit)
    }

    async fn query(&self, r: Request<QueryLedgerRequest>) -> Result<QueryLedgerResponse, ApiError> {
        let api = self.api()?;
        let set = list_scope(&r)?;
        let req = r.get_ref();
        let mut q = filter(req)?;
        let limit = page_size_u32(req.page_size, MAX_PAGE);
        let fp = fingerprint("fort.v1.QueryLedgerRequest", &req.encode_to_vec())?;
        let after = match PageCursor::decode(&req.page_token, QUERY, fp)? {
            Some(last) => Some(Cursor::parse(&last).map_err(|_| ApiError::PageTokenInvalid)?),
            None => None,
        };
        let vis =
            Visible::new(self.scopes()?, set, &req.project_id, Permission::LedgerRead).await?;
        q.streams = self.selected(&vis, std::mem::take(&mut q.streams)).await?;
        let body = req.include_body;
        let size = move |e: &SealedEntry| Ok(field_len(&convert::entry(e, body)?));
        let budget = SizeBudget {
            max: ENTRY_BUDGET,
            size: &size,
        };
        let (rows, next) = LedgerQuery::new(api.repo.as_ref())
            .entries(&q, after.as_ref(), limit, &budget)
            .await?;
        let entries = rows.iter().map(|e| convert::entry(e, body));
        let entries = entries.collect::<Result<Vec<_>, QueryError>>()?;
        let next_page_token = next.map_or_else(String::new, |c| {
            let (method, last_key) = (QUERY.to_owned(), c.encode());
            PageCursor {
                method,
                fingerprint: fp,
                last_key,
            }
            .encode()
        });
        tracing::debug!(
            streams = q.streams.len(),
            entries = entries.len(),
            "QueryLedger page"
        );
        let resp = QueryLedgerResponse {
            entries,
            next_page_token,
        };
        if resp.encoded_len() > RESPONSE_LIMIT {
            return Err(ApiError::TooLarge);
        }
        Ok(resp)
    }

    async fn streams(
        &self,
        r: Request<ListStreamsRequest>,
    ) -> Result<ListStreamsResponse, ApiError> {
        let api = self.api()?;
        let set = list_scope(&r)?;
        let req = r.get_ref();
        let size = usize::try_from(page_size_u32(req.page_size, MAX_PAGE)).unwrap_or(usize::MAX);
        let fp = fingerprint("fort.v1.ListStreamsRequest", &req.encode_to_vec())?;
        let after = PageCursor::decode(&req.page_token, LIST, fp)?;
        let vis =
            Visible::new(self.scopes()?, set, &req.project_id, Permission::LedgerRead).await?;
        let mut rows = vis.filter(api.repo.streams().await?).await?;
        rows.sort_by(|a, b| a.stream_id.as_str().cmp(b.stream_id.as_str()));
        rows.retain(|s| after.as_deref().is_none_or(|k| s.stream_id.as_str() > k));
        let more = rows.len() > size;
        rows.truncate(size);
        let q = LedgerQuery::new(api.repo.as_ref());
        let mut streams = Vec::with_capacity(rows.len());
        for summary in rows {
            let loss_records = q.loss_records(&summary.stream_id).await?;
            streams.push(convert::stream(&StreamRow {
                summary,
                loss_records,
            })?);
        }
        let next_page_token = match streams.last() {
            Some(last) if more => PageCursor {
                method: LIST.to_owned(),
                fingerprint: fp,
                last_key: last.stream_id.clone(),
            }
            .encode(),
            _ => String::new(),
        };
        Ok(ListStreamsResponse {
            streams,
            next_page_token,
        })
    }

    async fn verify(&self, req: &VerifyRangeRequest) -> Result<VerifyRangeResponse, Status> {
        let api = self.api()?;
        // The layer authorised this stream (LEDGER_STREAM scope).
        let stream = stream_id(&req.stream_id)?;
        let q = LedgerQuery::new(api.repo.as_ref());
        let report = match q.verify_range(&stream, req.from_seq, req.to_seq).await {
            Ok(r) => r,
            Err(QueryError::TooManyFindings { valid, count }) => {
                return Err(too_many_findings(valid, count));
            }
            Err(QueryError::TooLarge) => {
                return Err(ApiError::invalid(
                    "to_seq",
                    "the range is over 10,000,000 entries; export it and verify offline",
                )
                .into());
            }
            Err(e) => return Err(ApiError::from(e).into()),
        };
        tracing::debug!(
            stream = %stream,
            entries = report.entries_checked(),
            findings = report.findings().len(),
            "VerifyRange"
        );
        Ok(VerifyRangeResponse {
            report: Some(convert::report(&report)),
        })
    }
}

#[tonic::async_trait]
impl LedgerService for LedgerServiceApi {
    async fn query_ledger(
        &self,
        request: Request<QueryLedgerRequest>,
    ) -> Result<Response<QueryLedgerResponse>, Status> {
        Ok(Response::new(self.query(request).await?))
    }

    async fn list_streams(
        &self,
        request: Request<ListStreamsRequest>,
    ) -> Result<Response<ListStreamsResponse>, Status> {
        Ok(Response::new(self.streams(request).await?))
    }

    async fn get_checkpoint(
        &self,
        request: Request<GetCheckpointRequest>,
    ) -> Result<Response<GetCheckpointResponse>, Status> {
        let api = self.api()?;
        let req = request.get_ref();
        // The layer authorised this stream (LEDGER_STREAM scope).
        let stream = stream_id(&req.stream_id)?;
        let q = LedgerQuery::new(api.repo.as_ref());
        let cp = q
            .checkpoint(&stream, req.seq)
            .await
            .map_err(ApiError::from)?;
        Ok(Response::new(GetCheckpointResponse {
            checkpoint: Some(convert::checkpoint(&cp)?),
        }))
    }

    async fn verify_range(
        &self,
        request: Request<VerifyRangeRequest>,
    ) -> Result<Response<VerifyRangeResponse>, Status> {
        Ok(Response::new(self.verify(request.get_ref()).await?))
    }

    type ExportLedgerStream = BoxStream<ExportLedgerResponse>;

    async fn export_ledger(
        &self,
        request: Request<ExportLedgerRequest>,
    ) -> Result<Response<Self::ExportLedgerStream>, Status> {
        Ok(Response::new(
            super::ledger_export::start(self, request).await?,
        ))
    }

    async fn accept_heads(
        &self,
        request: Request<AcceptHeadsRequest>,
    ) -> Result<Response<AcceptHeadsResponse>, Status> {
        Ok(Response::new(
            super::ledger_accept::accept(self, request).await?,
        ))
    }
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
